// Recon: the slices a scan audits, proposed and ranked by a probe, or given by the scan configuration.

import { mayStartProbe } from "../budget.ts";
import type { Slice } from "../config.ts";
import { render } from "../prompts.ts";
import type { ProposedSlice } from "../reports.ts";
import { slicesReport } from "../reports.ts";
import type { ScanContext } from "./context.ts";
import { runProbe } from "./probe.ts";

// Every slice gets a recon.slice event, kept or not, so lineage can reach it and the cut is visible.
export async function recon(ctx: ScanContext): Promise<Slice[]> {
  const { config } = ctx;
  if (config.slices.length > 0) {
    const restrict = config.restrictToSlices ? new Set(config.restrictToSlices) : null;
    const kept: Slice[] = [];
    for (const slice of config.slices) {
      const keep = !restrict || restrict.has(slice.id);
      await ctx.record.append("recon.slice", {
        sliceId: slice.id,
        title: slice.title,
        entryPoints: slice.entryPoints,
        description: slice.description ?? "",
        source: "given",
        probeId: null,
        kept: keep,
        why: keep
          ? restrict
            ? "in the restricted slice list"
            : "given by the scan configuration"
          : "not in the restricted slice list",
      });
      ctx.sliceIds.add(slice.id);
      if (keep) kept.push(slice);
    }
    return kept;
  }

  if (!(await mayStartProbe(ctx))) return [];
  const result = await runProbe<ProposedSlice>(ctx, {
    kind: "recon",
    sliceId: null,
    attackFocus: null,
    startedBy: "scan",
    prompt: render(ctx.templates.recon, {
      sliceCount: String(config.recon.sliceCount),
      catalog: config.attackFocusCatalog.join(", "),
    }),
    report: slicesReport(),
  });
  // Ties keep the order the model gave.
  const ranked = result.items.map((s, i) => ({ s, i })).sort((a, b) => a.s.rank - b.s.rank || a.i - b.i);
  const kept: Slice[] = [];
  for (const [index, { s }] of ranked.entries()) {
    const slice: Slice = {
      id: `S${index + 1}`,
      title: s.title,
      entryPoints: s.entryPoints,
      description: s.description,
    };
    const keep = index < config.recon.sliceCount;
    await ctx.record.append("recon.slice", {
      sliceId: slice.id,
      title: s.title,
      entryPoints: s.entryPoints,
      description: s.description,
      source: "recon",
      probeId: result.probeId,
      rank: s.rank,
      reason: s.reason,
      kept: keep,
      why: keep
        ? `ranked ${index + 1} of ${ranked.length}, in the top ${config.recon.sliceCount}`
        : `ranked ${index + 1} of ${ranked.length}, below the top ${config.recon.sliceCount}`,
    });
    ctx.sliceIds.add(slice.id);
    if (keep) kept.push(slice);
  }
  return kept;
}
