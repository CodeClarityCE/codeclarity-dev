// Spend and time caps: checked before each probe and before each model call inside one.

import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { round } from "./cost.ts";
import type { ScanContext } from "./stages/context.ts";

export interface BudgetConfig {
  // Most this run may spend, in dollars.
  runCapUsd: number;
  // Most one probe is expected to cost; a probe starts only if this much is left under every cap.
  probeReserveUsd: number;
  // Most all hosted scans together may spend, counting every scan record in the records folder.
  hostedTotalCapUsd: number;
  // Wall-clock limit for the whole run, in hours.
  wallClockHours?: number;
}

export type StopReason = "run-cap" | "hosted-total-cap" | "wall-clock-cap";

export interface Stop {
  reason: StopReason;
  capUsd?: number;
  capHours?: number;
  runSpendUsd: number;
  hostedSpendUsd: number;
  elapsedMs: number;
  reserveUsd: number;
}

// Local models cost nothing and do not count toward the hosted total.
export const isHosted = (provider: string): boolean => provider !== "ollama";

// Sums the spend of every scan record under recordsDir, skipping local ones, replays and the one named in `except`.
export function earlierHostedSpend(recordsDir: string, except?: string): number {
  if (!existsSync(recordsDir)) return 0;
  let total = 0;
  for (const name of readdirSync(recordsDir)) {
    const dir = join(recordsDir, name);
    if (except && resolve(dir) === resolve(except)) continue;
    const headerFile = join(dir, "scan.json");
    const eventsFile = join(dir, "events.jsonl");
    if (!existsSync(headerFile) || !existsSync(eventsFile)) continue;
    const header = JSON.parse(readFileSync(headerFile, "utf8"));
    // Replays call no model, so they spend nothing.
    if (!isHosted(header.endpoint?.provider ?? "") || header.replayOf) continue;
    // Exchanges, not the final totals, so a scan that crashed still counts.
    for (const line of readFileSync(eventsFile, "utf8").split("\n")) {
      if (!line) continue;
      const event = JSON.parse(line);
      if (event.type === "model.exchange") total += event.data.costUsd ?? 0;
    }
  }
  return round(total);
}

// Returns why the scan must stop if spending reserveUsd more could pass a cap, or the clock has run out.
export function checkCaps(ctx: ScanContext, reserveUsd: number): Stop | null {
  if (ctx.caps.decide) return ctx.caps.decide(reserveUsd);
  const { budget } = ctx.config;
  const elapsedMs = ctx.clock().getTime() - ctx.caps.startedAt.getTime();
  const runSpendUsd = round(ctx.spend.costUsd);
  const hostedSpendUsd = ctx.caps.hosted ? round(ctx.caps.earlierHostedUsd + runSpendUsd) : 0;
  const base = { runSpendUsd, hostedSpendUsd, elapsedMs, reserveUsd };
  if (budget.wallClockHours !== undefined && elapsedMs >= budget.wallClockHours * 3_600_000)
    return { reason: "wall-clock-cap", capHours: budget.wallClockHours, ...base };
  if (runSpendUsd + reserveUsd > budget.runCapUsd) return { reason: "run-cap", capUsd: budget.runCapUsd, ...base };
  if (ctx.caps.hosted && hostedSpendUsd + reserveUsd > budget.hostedTotalCapUsd)
    return { reason: "hosted-total-cap", capUsd: budget.hostedTotalCapUsd, ...base };
  return null;
}

// Records the stop once and marks the scan as stopped.
export async function stopScan(ctx: ScanContext, stop: Stop): Promise<void> {
  if (ctx.caps.stopped) return;
  ctx.caps.stopped = stop;
  await ctx.record.append("scan.stopped", stop);
}

// Call before starting a probe; false means the scan has stopped and the probe must not run.
export async function mayStartProbe(ctx: ScanContext): Promise<boolean> {
  if (ctx.caps.stopped) return false;
  const stop = checkCaps(ctx, ctx.config.budget.probeReserveUsd);
  if (stop) await stopScan(ctx, stop);
  return !stop;
}
