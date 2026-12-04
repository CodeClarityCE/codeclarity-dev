// Merge: findings from every pass become one per vulnerability, first by rule, then by the model judging root cause.

import { mayStartProbe } from "../budget.ts";
import type { Finding, MergedFinding } from "../findings.ts";
import { render } from "../prompts.ts";
import type { ProposedMerge } from "../reports.ts";
import { mergesReport } from "../reports.ts";
import type { ScanContext } from "./context.ts";
import { samePlace } from "./iteration.ts";
import { runProbe } from "./probe.ts";

interface Group {
  kept: Finding;
  members: Finding[];
}

export async function merge(ctx: ScanContext, findings: Finding[]): Promise<MergedFinding[]> {
  let groups: Group[] = [];

  // By rule: a finding joins the first group holding one in the same place; the earliest finding is kept.
  for (const f of findings) {
    const group = groups.find((g) => g.members.some((m) => samePlace(m, f)));
    if (!group) {
      groups.push({ kept: f, members: [f] });
      continue;
    }
    const match = group.members.find((m) => samePlace(m, f))!;
    group.members.push(f);
    await ctx.record.append("merge.decision", {
      by: "rule",
      keptId: group.kept.id,
      mergedIds: [f.id],
      reason: `same file ${f.file} and attack focus ${f.attackFocus}; lines ${match.startLine}-${match.endLine} and ${f.startLine}-${f.endLine} are within 10 lines`,
      probeId: null,
    });
  }

  // By the model: one probe sees what is left and names the groups that share a root cause.
  if (groups.length > 1 && (await mayStartProbe(ctx))) {
    const ids = groups.map((g) => g.kept.id);
    const result = await runProbe<ProposedMerge>(ctx, {
      kind: "merge",
      sliceId: null,
      attackFocus: null,
      startedBy: "scan",
      guidance: [],
      prompt: render(ctx.templates.merge, {
        findings: groups.map((g) => findingLine(g.kept)).join("\n"),
      }),
      report: mergesReport(ids),
    });
    for (const m of result.items) {
      // The earliest group is kept, so the list keeps its order.
      const chosen = groups.filter((g) => m.findingIds.includes(g.kept.id));
      const [into, ...rest] = chosen;
      into.members.push(...rest.flatMap((g) => g.members));
      groups = groups.filter((g) => !rest.includes(g));
      await ctx.record.append("merge.decision", {
        by: "model",
        keptId: into.kept.id,
        mergedIds: rest.map((g) => g.kept.id),
        reason: m.rootCause,
        probeId: result.probeId,
      });
    }
  }

  return groups.map(({ kept, members }) => ({
    ...kept,
    mergedFrom: members.map((m) => m.id),
    mergedProbes: [...new Set(members.map((m) => m.probeId))],
  }));
}

// One line per finding in the merge prompt; the model's own text is kept to one line.
const findingLine = (f: Finding): string =>
  `- ${f.id}: ${f.file}:${f.startLine}-${f.endLine} ${f.attackFocus} ${f.cwe} ${f.severity}: ${f.explanation.replace(/\s+/g, " ")}`;
