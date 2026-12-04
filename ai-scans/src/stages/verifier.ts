// The verifier: a fresh-context probe per finding that assumes the finding is false and must cite the source-to-sink path.
// Iteration asks it about each new finding (an accepted one stops the hypothesis); merged findings reuse those verdicts.

import { mayStartProbe } from "../budget.ts";
import type { Finding, VerdictSummary } from "../findings.ts";
import { render } from "../prompts.ts";
import type { ProposedVerdict } from "../reports.ts";
import { verdictReport } from "../reports.ts";
import { wrapAsData } from "../tools.ts";
import type { ScanContext } from "./context.ts";
import type { Hypothesis } from "./iteration.ts";
import { runProbe } from "./probe.ts";

export interface Verdict extends VerdictSummary {
  findingId: string;
}

export interface Verifier {
  name: string;
  verdict(ctx: ScanContext, hypothesis: Hypothesis | null, finding: Finding): Promise<Verdict>;
}

export const MODEL_VERIFIER = "model";

// The verifier the scan uses unless a test gives another: the scan's own model, in a new probe.
export function modelVerifier(): Verifier {
  return {
    name: MODEL_VERIFIER,
    async verdict(ctx, hypothesis, finding) {
      const notVerified = (reason: string): Verdict => ({
        findingId: finding.id,
        accepted: false,
        reason,
        probeId: null,
        sourceToSink: [],
      });
      if (!(await mayStartProbe(ctx)))
        return notVerified(`not verified: the scan stopped (${ctx.caps.stopped?.reason})`);
      const { id: _id, probeId: _p, sliceId: _s, ...reported } = finding;
      const result = await runProbe<ProposedVerdict>(ctx, {
        kind: "verifier",
        sliceId: finding.sliceId,
        attackFocus: finding.attackFocus,
        ...(hypothesis ? { hypothesisId: hypothesis.id } : {}),
        findingId: finding.id,
        startedBy: "scan",
        guidance: [],
        prompt: render(ctx.templates.verifier, {
          findingId: finding.id,
          attackFocus: finding.attackFocus,
          // The finding quotes project code, so it is shown as data.
          finding: wrapAsData("the finding under review", JSON.stringify(reported, null, 2)),
        }),
        report: verdictReport(),
      });
      const v = result.items[0];
      if (!v) {
        const why = result.outcome === "stopped" ? "the scan stopped" : `the verifier probe ended ${result.outcome}`;
        return { ...notVerified(`not verified: ${why}`), probeId: result.probeId };
      }
      return {
        findingId: finding.id,
        accepted: v.verdict === "confirmed",
        reason: v.reason,
        probeId: result.probeId,
        sourceToSink: v.verdict === "confirmed" ? v.sourceToSink : [],
      };
    },
  };
}

// Asks the verifier once per finding and records the verdict; a finding verified before gets its earlier verdict.
export async function verify(ctx: ScanContext, hypothesis: Hypothesis | null, finding: Finding): Promise<Verdict> {
  const earlier = ctx.verdicts.get(finding.id);
  if (earlier) return earlier;
  const verdict = await ctx.verifier.verdict(ctx, hypothesis, finding);
  await ctx.record.append("verifier.verdict", {
    hypothesisId: hypothesis?.id ?? null,
    verifier: ctx.verifier.name,
    ...verdict,
  });
  ctx.verdicts.set(finding.id, verdict);
  return verdict;
}
