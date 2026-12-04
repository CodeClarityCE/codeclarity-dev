// The checkpoint driver seam: where a human (companion) or nobody (unattended) steers a scan.
// Recon, triage and iteration checkpoints happen in companion mode only; every mode has the findings checkpoint.

import type { Slice } from "./config.ts";
import type { CheckedFinding, Finding } from "./findings.ts";
import type { Hypothesis } from "./stages/iteration.ts";

// Text the driver attaches to a slice, hypothesis or finding; later probes on that target receive it.
export interface GuidanceInput {
  target: { kind: "slice" | "hypothesis" | "finding"; id: string };
  text: string;
  author: string;
}

export type NewSlice = Omit<Slice, "id">;
export interface NewHypothesis {
  sliceId: string;
  attackFocus: string;
  reason: string;
}

export type Checkpoint =
  | { kind: "recon"; slices: Slice[] }
  | { kind: "triage"; slices: Slice[]; hypotheses: Hypothesis[] }
  // Before each pass: the hypothesis, the pass about to start and what earlier passes found.
  | {
      kind: "iteration";
      slices: Slice[];
      hypothesis: Hypothesis;
      pass: number;
      findings: Finding[];
      // Hypotheses still waiting, in order.
      queued: Hypothesis[];
    }
  | { kind: "findings"; findings: CheckedFinding[] };

export type CheckpointDecision =
  | { kind: "recon"; remove: string[]; change: Slice[]; add: NewSlice[]; guidance: GuidanceInput[] }
  | { kind: "triage"; accept: string[]; reject: string[]; add: NewHypothesis[]; guidance: GuidanceInput[] }
  | {
      kind: "iteration";
      // stop ends this hypothesis, stop-all ends iteration, redirect replaces this hypothesis with a new one.
      action: "continue" | "stop" | "stop-all" | "redirect";
      redirect?: { sliceId?: string; attackFocus: string; reason: string };
      guidance: GuidanceInput[];
    }
  // Rejected findings leave the list; accepted ones count as found even if the verifier refuted them.
  // Older records have only `rejected`.
  | { kind: "findings"; rejected: string[]; accepted?: string[]; guidance?: GuidanceInput[] };

export interface CheckpointDriver {
  name: string;
  checkpoint(checkpoint: Checkpoint): Promise<CheckpointDecision>;
}

// The decision that changes nothing, for each checkpoint kind.
export function passDecision(cp: Checkpoint): CheckpointDecision {
  switch (cp.kind) {
    case "recon":
      return { kind: "recon", remove: [], change: [], add: [], guidance: [] };
    case "triage":
      return { kind: "triage", accept: [], reject: [], add: [], guidance: [] };
    case "iteration":
      return { kind: "iteration", action: "continue", guidance: [] };
    case "findings":
      return { kind: "findings", rejected: [] };
  }
}

// What is wrong with a decision for this checkpoint; empty when it can be applied.
export function decisionErrors(cp: Checkpoint, d: CheckpointDecision, catalog: readonly string[]): string[] {
  if (d.kind !== cp.kind) return [`a ${cp.kind} checkpoint got a ${d.kind} decision`];
  const errors: string[] = [];
  const sliceIds = new Set(cp.kind === "findings" ? [] : cp.slices.map((s) => s.id));
  const unknown = (what: string, ids: string[], known: Set<string>) => {
    for (const id of ids) if (!known.has(id)) errors.push(`unknown ${what} ${id}`);
  };
  const focus = (f: string) => {
    if (!catalog.includes(f)) errors.push(`attack focus ${f} is not in the catalog`);
  };
  const entryPoints = (s: { title?: string; entryPoints?: string[] }) => {
    if (!s.title?.trim()) errors.push("a slice needs a title");
    if (!Array.isArray(s.entryPoints) || s.entryPoints.length === 0) errors.push("a slice needs entry points");
  };
  // Targets the guidance may name: what the checkpoint shows, plus what the decision adds.
  const targets = { slice: new Set(sliceIds), hypothesis: new Set<string>(), finding: new Set<string>() };

  if (cp.kind === "recon" && d.kind === "recon") {
    unknown("slice", d.remove, sliceIds);
    unknown(
      "slice",
      d.change.map((s) => s.id),
      sliceIds,
    );
    for (const s of [...d.change, ...d.add]) entryPoints(s);
    for (const id of d.remove) targets.slice.delete(id);
  } else if (cp.kind === "triage" && d.kind === "triage") {
    const ids = new Set(cp.hypotheses.map((x) => x.id));
    unknown("hypothesis", d.accept, ids);
    unknown("hypothesis", d.reject, ids);
    for (const id of d.accept) if (d.reject.includes(id)) errors.push(`hypothesis ${id} is both accepted and rejected`);
    for (const a of d.add) {
      unknown("slice", [a.sliceId], sliceIds);
      focus(a.attackFocus);
      if (!a.reason?.trim()) errors.push("an added hypothesis needs a reason");
    }
    for (const id of ids) targets.hypothesis.add(id);
  } else if (cp.kind === "iteration" && d.kind === "iteration") {
    if (!["continue", "stop", "stop-all", "redirect"].includes(d.action)) errors.push(`unknown action ${d.action}`);
    if (d.action === "redirect") {
      if (!d.redirect) errors.push("redirect needs an attack focus and a reason");
      else {
        if (d.redirect.sliceId !== undefined) unknown("slice", [d.redirect.sliceId], sliceIds);
        focus(d.redirect.attackFocus);
        if (!d.redirect.reason?.trim()) errors.push("redirect needs a reason");
      }
    }
    targets.hypothesis.add(cp.hypothesis.id);
    for (const q of cp.queued) targets.hypothesis.add(q.id);
    for (const f of cp.findings) targets.finding.add(f.id);
  } else if (cp.kind === "findings" && d.kind === "findings") {
    const ids = new Set(cp.findings.map((f) => f.id));
    unknown("finding", d.rejected, ids);
    unknown("finding", d.accepted ?? [], ids);
    for (const id of d.accepted ?? [])
      if (d.rejected.includes(id)) errors.push(`finding ${id} is both accepted and rejected`);
    for (const id of ids) targets.finding.add(id);
  }
  for (const g of d.guidance ?? []) {
    if (!g.text?.trim()) errors.push("guidance needs text");
    if (!g.author?.trim()) errors.push("guidance needs an author");
    if (!targets[g.target?.kind]?.has(g.target.id))
      errors.push(`guidance names unknown ${g.target?.kind} ${g.target?.id}`);
  }
  return errors;
}
