// What the CLI prints after a scan. Every line goes through oneLine, so model text stays plain.

import type { Finding } from "./findings.ts";
import type { ScanResult } from "./scan.ts";
import { oneLine } from "./text.ts";

export function formatScanSummary(result: ScanResult): string {
  const { usage, costUsd } = result.spend;
  const lines = [
    `scan record: ${result.recordDir}`,
    `probes: ${result.probes.map((p) => `${p.probeId} ${p.outcome}`).join(", ")}`,
    `tokens: in ${usage.inputTokens}, out ${usage.outputTokens}, cache read ${usage.cacheReadTokens}, cache write ${usage.cacheWriteTokens}`,
    `cost: $${costUsd.toFixed(4)}`,
    ...(result.stopped ? [`stopped early: ${result.stopped.reason}`] : []),
    ...(result.containment.blocksNote
      ? [`CONTAINMENT FAILURES: ${result.containment.failures}; the scan note is blocked until the harness is fixed`]
      : []),
    `findings: ${result.findings.length}`,
    ...result.findings.map(findingLine),
    `observations: ${result.observations.length}`,
    ...result.observations.map((o) => `  ${o.file}:${o.line} ${o.text} (${o.note})`),
  ];
  return lines.map(oneLine).join("\n") + "\n";
}

export const findingLine = (f: Finding): string =>
  `  ${f.id} ${f.severity} ${f.cwe} ${f.file}:${f.startLine}-${f.endLine} ${f.explanation}`;
