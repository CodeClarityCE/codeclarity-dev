// Checkpoints: asks the driver, checks and records its decision with the time it took, and attaches its guidance.

import type { Slice } from "../config.ts";
import type { Checkpoint, CheckpointDecision, GuidanceInput } from "../driver.ts";
import { decisionErrors } from "../driver.ts";
import type { ScanContext } from "./context.ts";
import type { Hypothesis, TriageSteer } from "./iteration.ts";
import { recordHypothesis } from "./triage.ts";

// Guidance as the scan holds it; probes on its target receive it.
export interface Guidance extends GuidanceInput {
  id: string;
  // For a finding: the hypothesis that found it, whose later probes receive the guidance too.
  hypothesisId: string | null;
}

type DecisionOf<K extends Checkpoint["kind"]> = Extract<CheckpointDecision, { kind: K }>;

export async function checkpoint<C extends Checkpoint>(ctx: ScanContext, cp: C): Promise<DecisionOf<C["kind"]>> {
  const started = ctx.clock().getTime();
  const decision = await ctx.driver.checkpoint(cp);
  const timeSpentMs = ctx.clock().getTime() - started;
  const errors = decisionErrors(cp, decision, ctx.config.attackFocusCatalog);
  if (errors.length)
    throw new Error(`the ${ctx.driver.name} driver's ${cp.kind} decision cannot be applied: ${errors.join("; ")}`);
  ctx.checkpointTimeMs += timeSpentMs;
  await ctx.record.append("checkpoint", { kind: cp.kind, driver: ctx.driver.name, decision, timeSpentMs });
  for (const g of decision.guidance ?? []) {
    const guidance: Guidance = {
      id: `G${ctx.guidance.length + 1}`,
      target: { kind: g.target.kind, id: g.target.id },
      text: g.text,
      author: g.author,
      hypothesisId: g.target.kind === "finding" && cp.kind === "iteration" ? cp.hypothesis.id : null,
    };
    ctx.guidance.push(guidance);
    await ctx.record.append("guidance", {
      guidanceId: guidance.id,
      author: guidance.author,
      target: guidance.target,
      text: guidance.text,
      checkpoint: cp.kind,
    });
  }
  return decision as DecisionOf<C["kind"]>;
}

// The guidance a probe receives: what was attached to its slice, its hypothesis, its finding, or a finding of its
// hypothesis.
export function guidanceFor(
  ctx: ScanContext,
  probe: { sliceId: string | null; hypothesisId?: string; findingId?: string },
): Guidance[] {
  return ctx.guidance.filter((g) => {
    if (g.target.kind === "slice") return g.target.id === probe.sliceId;
    if (g.target.kind === "hypothesis") return g.target.id === probe.hypothesisId;
    return g.target.id === probe.findingId || (g.hypothesisId !== null && g.hypothesisId === probe.hypothesisId);
  });
}

// The prompt section that carries guidance to the model.
export function guidanceSection(guidance: Guidance[]): string {
  if (!guidance.length) return "";
  const lines = guidance.map((g) => `- ${g.id} (on ${g.target.kind} ${g.target.id}, from ${g.author}): ${g.text}`);
  return `\n\nGuidance from the person steering this scan:\n${lines.join("\n")}\n`;
}

// After recon: the driver may remove, change and add slices; each edit is a recon.edit event.
export async function reconCheckpoint(ctx: ScanContext, slices: Slice[]): Promise<Slice[]> {
  const d = await checkpoint(ctx, { kind: "recon", slices });
  const removed = new Set(d.remove);
  const changed = new Map(d.change.map((s) => [s.id, s]));
  for (const id of d.remove) await ctx.record.append("recon.edit", { action: "removed", sliceId: id });
  for (const s of d.change) {
    const before = slices.find((x) => x.id === s.id);
    await ctx.record.append("recon.edit", { action: "changed", sliceId: s.id, before, after: s });
  }
  const kept = slices.filter((s) => !removed.has(s.id)).map((s) => changed.get(s.id) ?? s);
  for (const n of d.add) {
    const id = freeId("S", ctx.sliceIds);
    const slice: Slice = { id, title: n.title, entryPoints: n.entryPoints, description: n.description ?? "" };
    // The recon.slice event comes first, so lineage finds it for this slice.
    await ctx.record.append("recon.slice", {
      sliceId: id,
      title: slice.title,
      entryPoints: slice.entryPoints,
      description: slice.description,
      source: "user",
      probeId: null,
      kept: true,
      why: "added at the recon checkpoint",
    });
    await ctx.record.append("recon.edit", { action: "added", sliceId: id, after: slice });
    kept.push(slice);
  }
  return kept;
}

// After triage: the driver may accept, reject and add hypotheses; added ones are the user's.
export async function triageCheckpoint(
  ctx: ScanContext,
  slices: Slice[],
  hypotheses: Hypothesis[],
): Promise<{ hypotheses: Hypothesis[]; steer: TriageSteer }> {
  const d = await checkpoint(ctx, { kind: "triage", slices, hypotheses });
  const all = [...hypotheses];
  for (const a of d.add) {
    const h = userHypothesis(ctx, a.sliceId, a.attackFocus, a.reason);
    await recordHypothesis(ctx, h);
    all.push(h);
  }
  return { hypotheses: all, steer: { accepted: new Set(d.accept), rejected: new Set(d.reject) } };
}

export const userHypothesis = (ctx: ScanContext, sliceId: string, attackFocus: string, reason: string): Hypothesis => ({
  id: ctx.nextHypothesisId(),
  sliceId,
  attackFocus,
  reason,
  likelihood: null,
  source: "user",
  triageProbeId: null,
  taint: [],
});

// The first prefix+n id not taken; the id is then taken.
export function freeId(prefix: string, taken: Set<string>): string {
  let n = 1;
  while (taken.has(`${prefix}${n}`)) n += 1;
  const id = `${prefix}${n}`;
  taken.add(id);
  return id;
}
