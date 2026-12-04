// Triage: one probe per slice with the open attack focus, shown that slice's Semgrep results; it outputs hypotheses.

import { mayStartProbe } from "../budget.ts";
import type { Slice } from "../config.ts";
import { render } from "../prompts.ts";
import type { ProposedHypothesis } from "../reports.ts";
import { hypothesesReport } from "../reports.ts";
import type { SemgrepLead } from "../semgrep.ts";
import { parseSemgrepOutput } from "../semgrep.ts";
import type { ScanContext } from "./context.ts";
import type { Hypothesis } from "./iteration.ts";
import { wrapAsData } from "../tools.ts";
import { callTool, runProbe } from "./probe.ts";

export const OPEN_FOCUS = "open";

export async function triage(ctx: ScanContext, slices: Slice[]): Promise<Hypothesis[]> {
  const hypotheses: Hypothesis[] = [];
  for (const slice of slices) {
    const semgrep = await semgrepFor(ctx, slice);
    if (!(await mayStartProbe(ctx))) break;
    const result = await runProbe<ProposedHypothesis>(ctx, {
      kind: "triage",
      sliceId: slice.id,
      attackFocus: OPEN_FOCUS,
      startedBy: "scan",
      prompt: render(ctx.templates.triage, {
        ...sliceVars(slice),
        catalog: ctx.config.attackFocusCatalog.join(", "),
        semgrep: semgrep.text,
      }),
      report: hypothesesReport(ctx.config.attackFocusCatalog),
    });
    if (result.outcome === "stopped") break;
    for (const h of result.items) {
      const hypothesis: Hypothesis = {
        id: ctx.nextHypothesisId(),
        sliceId: slice.id,
        attackFocus: h.attackFocus,
        reason: h.reason,
        likelihood: h.likelihood,
        source: "triage",
        triageProbeId: result.probeId,
        taint: semgrep.leads.filter((l) => l.taint && l.attackFoci.includes(h.attackFocus)),
      };
      await recordHypothesis(ctx, hypothesis);
      hypotheses.push(hypothesis);
    }
  }
  return hypotheses;
}

export const sliceVars = (slice: Slice) => ({
  sliceId: slice.id,
  sliceTitle: slice.title,
  sliceDescription: slice.description ?? "",
  entryPoints: slice.entryPoints.map((p) => `- ${p}`).join("\n"),
});

export async function recordHypothesis(ctx: ScanContext, h: Hypothesis, extra: object = {}): Promise<void> {
  const { id, triageProbeId, ...rest } = h;
  await ctx.record.append("hypothesis", { hypothesisId: id, ...rest, probeId: triageProbeId, ...extra });
}

// Runs Semgrep on each entry point of the slice, when the scan has it; the calls are recorded like a probe's.
async function semgrepFor(ctx: ScanContext, slice: Slice): Promise<{ text: string; leads: SemgrepLead[] }> {
  if (!ctx.toolbox.definitions.some((d) => d.name === "semgrep_scan"))
    return { text: "(Semgrep is not available in this scan)", leads: [] };
  const parts: string[] = [];
  const leads: SemgrepLead[] = [];
  for (const path of slice.entryPoints) {
    const result = await callTool(ctx, { probeId: null, toolUseId: null }, "semgrep_scan", { path });
    if (result.outcome === "ok") {
      parts.push(`${path}:\n${wrapAsData("semgrep_scan", result.content)}`);
      leads.push(...parseSemgrepOutput(result.content));
    } else parts.push(`${path}: not scanned (${result.outcome === "refused" ? result.reason : "withheld"})`);
  }
  await ctx.record.append("triage.semgrep", { sliceId: slice.id, leads });
  return { text: parts.join("\n"), leads };
}
