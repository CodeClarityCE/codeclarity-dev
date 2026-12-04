// Iteration: passes on the hypotheses worth it, each recorded with why it was or wasn't iterated, until a stop rule.

import { mayStartProbe } from "../budget.ts";
import type { Slice } from "../config.ts";
import type { Finding } from "../findings.ts";
import { render } from "../prompts.ts";
import type { SemgrepLead } from "../semgrep.ts";
import type { ScanContext } from "./context.ts";
import { runProbe } from "./probe.ts";
import { recordHypothesis, sliceVars } from "./triage.ts";
import { verify } from "./verifier.ts";
import { checkpoint, userHypothesis } from "./checkpoints.ts";

export interface Hypothesis {
  id: string;
  sliceId: string;
  attackFocus: string;
  reason: string;
  // Null when the hypothesis did not come from triage (brute force, or given by a smoke configuration).
  likelihood: number | null;
  // user: added at the triage checkpoint, or a redirect during iteration; its probes are started by the user.
  source: "triage" | "brute-force" | "given" | "user";
  triageProbeId: string | null;
  // Semgrep taint findings on the slice for this attack focus.
  taint: SemgrepLead[];
}

export type IterationStop =
  "verifier-accepted" | "nothing-new" | "pass-max" | "refusal" | "scan-stopped" | "user-stopped" | "user-redirected";

// What the driver decided at the triage checkpoint (companion mode).
export interface TriageSteer {
  accepted: Set<string>;
  rejected: Set<string>;
}

// Decides which hypotheses are iterated and records the decision and its reason for every one.
// Hypotheses the user accepted or added are always iterated and those rejected never; the cap fills with the rest.
export async function selectHypotheses(
  ctx: ScanContext,
  hypotheses: Hypothesis[],
  steer: TriageSteer = { accepted: new Set(), rejected: new Set() },
): Promise<Hypothesis[]> {
  const { likelihoodThreshold, maxHypotheses } = ctx.config.iteration;
  const bruteForce = ctx.config.mode === "brute-force";
  const forced = (h: Hypothesis) => h.source === "user" || steer.accepted.has(h.id);
  const strong = (h: Hypothesis) =>
    h.source !== "triage" || (h.likelihood ?? 0) > likelihoodThreshold || h.taint.length > 0;
  // Strongest first, so the cap drops the weakest; ties keep triage order.
  const rank = (list: Hypothesis[]) =>
    list
      .map((h, i) => ({ h, i }))
      .sort((a, b) => (b.h.likelihood ?? 1) - (a.h.likelihood ?? 1) || a.i - b.i)
      .map(({ h }) => h);
  const must = hypotheses.filter(forced);
  const ranked = rank(hypotheses.filter((h) => !forced(h) && !steer.rejected.has(h.id) && strong(h)));
  const chosenIds = new Set(
    [...must, ...(bruteForce ? ranked : ranked.slice(0, Math.max(0, maxHypotheses - must.length)))].map((h) => h.id),
  );
  const chosen = rank(hypotheses.filter((h) => chosenIds.has(h.id)));

  for (const h of hypotheses) {
    const iterate = chosenIds.has(h.id);
    await ctx.record.append("iteration.decision", {
      hypothesisId: h.id,
      sliceId: h.sliceId,
      attackFocus: h.attackFocus,
      iterate,
      reason: decisionReason(ctx, h, strong(h), iterate, steer),
    });
  }
  return chosen;
}

function decisionReason(ctx: ScanContext, h: Hypothesis, strong: boolean, iterate: boolean, steer: TriageSteer) {
  const { likelihoodThreshold, maxHypotheses } = ctx.config.iteration;
  if (h.source === "user") return "added at the triage checkpoint";
  if (steer.accepted.has(h.id)) return "accepted at the triage checkpoint";
  if (steer.rejected.has(h.id)) return "rejected at the triage checkpoint";
  if (h.source === "brute-force") return "brute-force mode iterates every attack focus on every slice";
  if (h.source === "given") return "given by the scan configuration";
  const why: string[] = [];
  if ((h.likelihood ?? 0) > likelihoodThreshold) why.push(`likelihood ${h.likelihood} above ${likelihoodThreshold}`);
  for (const t of h.taint) why.push(`Semgrep taint finding ${t.rule} at ${t.file}:${t.startLine}`);
  if (!strong)
    return `weak: likelihood ${h.likelihood} not above ${likelihoodThreshold}, and no Semgrep taint finding for ${h.attackFocus}`;
  if (!iterate) return `strong (${why.join("; ")}), but past the cap of ${maxHypotheses} iterated hypotheses`;
  return `strong: ${why.join("; ")}`;
}

// Same place: same file and attack focus, lines within 10 of each other.
export const samePlace = (a: Finding, b: Finding): boolean =>
  a.file === b.file &&
  a.attackFocus === b.attackFocus &&
  a.startLine <= b.endLine + 10 &&
  b.startLine <= a.endLine + 10;

// Runs passes on each chosen hypothesis until a stop rule; returns every finding of every pass and its hypothesis.
// In companion mode a checkpoint before each pass lets the driver stop, redirect or end iteration.
export async function iterate(
  ctx: ScanContext,
  slices: Slice[],
  chosen: Hypothesis[],
): Promise<{ findings: Finding[]; hypothesisOf: Map<string, Hypothesis> }> {
  const { passMin, passMax, stopAfterPassesWithNothingNew } = ctx.config.iteration;
  const all: Finding[] = [];
  const hypothesisOf = new Map<string, Hypothesis>();
  const queue = [...chosen];
  let stopAll = false;
  for (let h = queue.shift(); h; h = queue.shift()) {
    if (ctx.caps.stopped) break;
    const slice = slices.find((s) => s.id === h.sliceId)!;
    const known: Finding[] = [];
    let passes = 0;
    let nothingNewRun = 0;
    let accepted = false;
    let stop: IterationStop | null = stopAll ? "user-stopped" : null;
    while (!stop) {
      if (ctx.config.mode === "companion") {
        const d = await checkpoint(ctx, {
          kind: "iteration",
          slices,
          hypothesis: h,
          pass: passes + 1,
          findings: [...known],
          queued: [...queue],
        });
        if (d.action === "stop-all") stopAll = true;
        if (d.action === "stop" || d.action === "stop-all") stop = "user-stopped";
        if (d.action === "redirect") {
          const r = d.redirect!;
          const next = userHypothesis(ctx, r.sliceId ?? h.sliceId, r.attackFocus, r.reason);
          await recordHypothesis(ctx, next, { redirectedFrom: h.id });
          await ctx.record.append("iteration.decision", {
            hypothesisId: next.id,
            sliceId: next.sliceId,
            attackFocus: next.attackFocus,
            iterate: true,
            reason: `redirected from ${h.id} at an iteration checkpoint`,
          });
          queue.unshift(next);
          stop = "user-redirected";
        }
        if (stop) break;
      }
      if (!(await mayStartProbe(ctx))) {
        stop = "scan-stopped";
        break;
      }
      passes += 1;
      const result = await runProbe(ctx, {
        kind: "iteration",
        sliceId: h.sliceId,
        attackFocus: h.attackFocus,
        hypothesisId: h.id,
        pass: passes,
        startedBy: h.source === "user" ? "user" : "scan",
        prompt: render(ctx.templates.probe, {
          ...sliceVars(slice),
          attackFocus: h.attackFocus,
          catalog: ctx.config.attackFocusCatalog.join(", "),
          hypothesisId: h.id,
          hypothesis: h.reason,
          pass: String(passes),
          passMax: String(passMax),
          earlierFindings: known.length
            ? known.map((f) => `- ${f.file}:${f.startLine}-${f.endLine} ${f.cwe}`).join("\n")
            : "- nothing yet",
        }),
      });
      if (result.outcome === "stopped") {
        // A pass cut short by a cap does not count.
        passes -= 1;
        stop = "scan-stopped";
        break;
      }
      all.push(...result.findings);
      for (const f of result.findings) hypothesisOf.set(f.id, h);
      const fresh = result.findings.filter((f) => !known.some((k) => samePlace(k, f)));
      known.push(...fresh);
      for (const f of fresh) accepted = (await verify(ctx, h, f)).accepted || accepted;
      nothingNewRun = fresh.length ? 0 : nothingNewRun + 1;

      if (result.outcome === "refusal") stop = "refusal";
      else if (passes >= passMin && accepted) stop = "verifier-accepted";
      else if (passes >= passMin && nothingNewRun >= stopAfterPassesWithNothingNew) stop = "nothing-new";
      else if (passes >= passMax) stop = "pass-max";
    }
    await ctx.record.append("iteration.stopped", {
      hypothesisId: h.id,
      reason: stop,
      passes,
      newFindings: known.map((f) => f.id),
    });
  }
  return { findings: all, hypothesisOf };
}
