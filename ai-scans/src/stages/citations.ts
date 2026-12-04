// The citation check: each cited file must exist, the lines must be in range and the quote must match them.
// Files are read through the recorded read_file tool, so replay runs the check again on the same text.

import type { CitationFlag, Finding } from "../findings.ts";
import type { ScanContext } from "./context.ts";
import { callTool } from "./probe.ts";

// Whitespace differences never count as a mismatch.
const squash = (text: string): string => text.replace(/\s+/g, " ").trim();

export async function checkCitations(ctx: ScanContext, finding: Finding): Promise<CitationFlag[]> {
  const flags: CitationFlag[] = [];
  for (const [index, c] of finding.citations.entries()) {
    const flag = (kind: CitationFlag["flag"], detail: string) => flags.push({ citation: index, flag: kind, detail });
    const result = await callTool(ctx, { probeId: null, toolUseId: null }, "read_file", {
      path: c.file,
      startLine: c.startLine,
      endLine: c.endLine,
    });
    if (result.outcome !== "ok") {
      flag("missing-file", `${c.file}: ${result.outcome === "refused" ? result.reason : "withheld"}`);
      continue;
    }
    const [head, ...body] = result.content.split("\n");
    const total = Number(head.match(/\(lines \d+-\d+ of (\d+)\)$/)?.[1] ?? 0);
    if (c.startLine > total || c.endLine > total || c.endLine < c.startLine) {
      flag("lines-out-of-range", `${c.file} has ${total} lines; the citation names ${c.startLine}-${c.endLine}`);
      if (c.startLine > total) continue;
    }
    const cited = body.map((line) => line.replace(/^\s*\d+\| /, "")).join("\n");
    if (!squash(cited).includes(squash(c.quote)))
      flag("quote-mismatch", `the quote is not in ${c.file}:${c.startLine}-${Math.min(c.endLine, total)}`);
  }
  await ctx.record.append("citation.check", { findingId: finding.id, citations: finding.citations.length, flags });
  return flags;
}
