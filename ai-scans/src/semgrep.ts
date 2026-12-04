// Reading semgrep_scan output back: which results are taint findings, and which attack focus their CWE belongs to.

import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

export interface SemgrepLead {
  file: string;
  startLine: number;
  endLine: number;
  rule: string;
  taint: boolean;
  cwes: string[];
  // Attack foci the CWEs map to; empty when none does.
  attackFoci: string[];
}

// CWE to attack focus, for the catalog in the spec.
export const FOCUS_OF_CWE: Record<string, string> = {
  "CWE-77": "injection",
  "CWE-78": "injection",
  "CWE-89": "injection",
  "CWE-90": "injection",
  "CWE-94": "injection",
  "CWE-95": "injection",
  "CWE-943": "injection",
  "CWE-79": "xss",
  "CWE-80": "xss",
  "CWE-22": "path-traversal",
  "CWE-23": "path-traversal",
  "CWE-73": "path-traversal",
  "CWE-918": "ssrf",
  "CWE-284": "broken-access-control",
  "CWE-285": "broken-access-control",
  "CWE-639": "broken-access-control",
  "CWE-862": "broken-access-control",
  "CWE-863": "broken-access-control",
  "CWE-502": "unsafe-deserialization",
};

// One semgrep_scan line: `path:start-end rule (SEVERITY[, taint][, CWE-n...]): message`.
const LINE = /^(.+?):(\d+)-(\d+) (\S+) \(([^)]*)\): /;

export function parseSemgrepOutput(content: string): SemgrepLead[] {
  const leads: SemgrepLead[] = [];
  for (const line of content.split("\n")) {
    const m = LINE.exec(line);
    if (!m) continue;
    const tags = m[5].split(", ");
    const cwes = tags.filter((t) => /^CWE-\d+$/.test(t));
    leads.push({
      file: m[1],
      startLine: Number(m[2]),
      endLine: Number(m[3]),
      rule: m[4],
      taint: tags.includes("taint"),
      cwes,
      attackFoci: [...new Set(cwes.flatMap((c) => FOCUS_OF_CWE[c] ?? []))],
    });
  }
  return leads;
}

// Ids of the rules in the pinned rule set that run in taint mode; empty when the folder cannot be read.
export function taintRuleIds(rulesDir: string): Set<string> {
  const ids = new Set<string>();
  let files: string[];
  try {
    files = readdirSync(rulesDir, { recursive: true, encoding: "utf8" });
  } catch {
    return ids;
  }
  for (const file of files) {
    if (!/\.ya?ml$/.test(file) || file.includes(".test.")) continue;
    let current: string | null = null;
    for (const line of readFileSync(join(rulesDir, file), "utf8").split("\n")) {
      const id = /^\s*-\s+id:\s*["']?([\w.-]+)/.exec(line);
      if (id) current = id[1];
      else if (current && /^\s+mode:\s*taint\b/.test(line)) ids.add(current);
    }
  }
  return ids;
}

// The CWE ids a Semgrep result's metadata names, such as "CWE-89: Improper Neutralization...".
export function cwesOf(metadata: unknown): string[] {
  const raw = (metadata as { cwe?: unknown } | undefined)?.cwe;
  const list = Array.isArray(raw) ? raw : raw ? [raw] : [];
  return [...new Set(list.flatMap((c) => (typeof c === "string" ? (c.match(/CWE-\d+/) ?? []) : [])))];
}
