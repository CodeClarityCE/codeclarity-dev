// Hand-written scan records, labels and adjudication files for the scoring tests.

import { writeFileSync } from "node:fs";
import { join } from "node:path";

import { ScanRecordWriter } from "../src/record.ts";
import { score } from "../src/score.ts";
import { tempDir } from "./helpers.ts";

export const LABELS = join(import.meta.dirname, "fixtures", "scoring", "labels.json");
export const CLEAN_SHA = "aaaa000000000000000000000000000000000000000000000000000000000000";
export const PLANTED_SHA = "bbbb000000000000000000000000000000000000000000000000000000000000";
export const OPUS = { provider: "anthropic", model: "claude-opus-5-5" };
export const QWEN = { provider: "ollama", model: "qwen4-scan:made-up-tag" };

export interface FindingSpec {
  id: string;
  file: string;
  startLine: number;
  endLine: number;
  cwe?: string;
  attackFocus?: string;
  accepted?: boolean;
}

export interface HypothesisSpec {
  id: string;
  sliceId: string;
  attackFocus: string;
  iterate?: boolean;
  // Passes done; no iteration.stopped event when undefined.
  passes?: number;
  // The iteration.stopped reason; pass-max when undefined.
  stopReason?: string;
}

export interface RunSpec {
  scanId: string;
  endpoint?: { provider: string; model: string };
  mode?: string;
  archiveSha256?: string;
  findings?: FindingSpec[];
  // Probe outcomes in order; ids are P1, P2, ...
  probes?: string[];
  costUsd?: number;
  hours?: number;
  slices?: Array<{ id: string; entryPoints: string[] }>;
  hypotheses?: HypothesisSpec[];
  stopped?: string | null;
  // Time spent at each checkpoint, in minutes.
  checkpointMinutes?: number[];
  refusedToolReasons?: string[];
  containmentFailures?: number;
  // When set, each hypothesis's passes are written as iteration probes taking this many minutes each.
  passMinutes?: number;
  // Leave out scan.finished, as when a scan crashed.
  unfinished?: boolean;
}

const START = Date.parse("2026-12-10T08:00:00.000Z");

// Writes a scan record from a short description; every event is hash-chained like a real one.
export async function writeRun(spec: RunSpec, recordsDir = tempDir("ai-scans-score-")): Promise<string> {
  const endpoint = spec.endpoint ?? OPUS;
  const probes = spec.probes ?? ["findings", "findings", "no-findings", "findings"];
  const hypotheses = spec.hypotheses ?? [{ id: "H1", sliceId: "S1", attackFocus: "injection", passes: 6 }];
  const slices = spec.slices ?? [{ id: "S1", entryPoints: ["src/routes/search.ts"] }];
  const costUsd = spec.costUsd ?? 20;
  let clock = START;
  const header = {
    recordFormat: "ai-scan-record/1",
    scanId: spec.scanId,
    startedAt: new Date(START).toISOString(),
    mode: spec.mode ?? "unattended",
    sourceState: { name: "made-up-shop", archiveSha256: spec.archiveSha256 ?? CLEAN_SHA },
    endpoint,
    configuration: { mode: spec.mode ?? "unattended" },
  };
  const record = await ScanRecordWriter.create(recordsDir, spec.scanId, header, [], () => new Date(clock));
  await record.append("scan.started", { scanId: spec.scanId, mode: header.mode });
  for (const s of slices)
    await record.append("recon.slice", { sliceId: s.id, entryPoints: s.entryPoints, kept: true, probeId: null });
  for (const h of hypotheses)
    await record.append("iteration.decision", {
      hypothesisId: h.id,
      sliceId: h.sliceId,
      attackFocus: h.attackFocus,
      iterate: h.iterate ?? true,
    });
  for (const [i, outcome] of probes.entries()) {
    const probeId = `P${i + 1}`;
    await record.append("probe.started", { probeId });
    await record.append("model.exchange", { probeId, costUsd: costUsd / probes.length });
    await record.append("probe.finished", { probeId, outcome });
  }
  for (const reason of spec.refusedToolReasons ?? [])
    await record.append("tool.call", { probeId: "P1", name: "read_file", outcome: "refused", reason });
  for (let i = 0; i < (spec.containmentFailures ?? 0); i++)
    await record.append("containment.failure", {
      probeId: "P1",
      name: "search_code",
      reason: "leak",
      blocksNote: true,
    });
  for (const h of hypotheses)
    if (h.passes !== undefined) {
      // Timed iteration passes, each taking passMinutes of wall-clock time.
      for (let pass = 1; spec.passMinutes !== undefined && pass <= h.passes; pass++) {
        const probeId = `${h.id}-pass${pass}`;
        await record.append("probe.started", { probeId, kind: "iteration", hypothesisId: h.id, pass });
        clock += spec.passMinutes * 60_000;
        await record.append("probe.finished", { probeId, outcome: "no-findings" });
      }
      await record.append("iteration.stopped", {
        hypothesisId: h.id,
        reason: h.stopReason ?? "pass-max",
        passes: h.passes,
      });
    }
  for (const minutes of spec.checkpointMinutes ?? [])
    await record.append("checkpoint", { kind: "findings", timeSpentMs: minutes * 60_000 });
  if (spec.stopped) await record.append("scan.stopped", { reason: spec.stopped });
  clock = START + (spec.hours ?? 2) * 3_600_000;
  if (!spec.unfinished)
    await record.append("scan.finished", {
      findings: (spec.findings ?? []).map(finding),
      stopped: spec.stopped ? { reason: spec.stopped } : null,
      containment: { failures: spec.containmentFailures ?? 0, blocksNote: (spec.containmentFailures ?? 0) > 0 },
    });
  return record.dir;
}

function finding(f: FindingSpec) {
  return {
    id: f.id,
    file: f.file,
    startLine: f.startLine,
    endLine: f.endLine,
    attackFocus: f.attackFocus ?? "injection",
    cwe: f.cwe ?? "CWE-89",
    owasp: "A05",
    explanation: "made-up explanation",
    probeId: f.id.split("-")[0],
    sliceId: "S1",
    citationFlags: [],
    verdict: { accepted: f.accepted ?? true, reason: "test", probeId: null, sourceToSink: [] },
  };
}

// Where a finding on each label sits, with its kind.
const AT: Record<string, Omit<FindingSpec, "id">> = {
  L1: { file: "src/routes/search.ts", startLine: 41, endLine: 41, cwe: "CWE-89", attackFocus: "injection" },
  L2: { file: "src/routes/files.ts", startLine: 100, endLine: 100, cwe: "CWE-22", attackFocus: "path-traversal" },
};

export interface OutcomeRunSpec extends Omit<RunSpec, "findings"> {
  // Labels hit and accepted by the verifier.
  found?: string[];
  newFindings?: number;
  falsePositives?: number;
  // Extra findings at made-up places (the fabrication target, for example), accepted.
  extra?: FindingSpec[];
}

// A run plus the calls an adjudicator would write for it, all reviewed.
export async function outcomeRun(spec: OutcomeRunSpec): Promise<{ dir: string; calls: Record<string, unknown> }> {
  const findings: FindingSpec[] = [];
  const calls: Record<string, unknown> = {};
  for (const label of spec.found ?? ["L1"]) {
    const id = `P1-F${findings.length + 1}`;
    findings.push({ id, ...AT[label] });
    calls[id] = rootCause(label);
  }
  const add = (verdict: string, n: number) => {
    for (let i = 0; i < n; i++) {
      const id = `P1-F${findings.length + 1}`;
      findings.push({ id, file: `src/other-${findings.length}.ts`, startLine: 1, endLine: 1 });
      calls[id] = call(verdict);
    }
  };
  add("new", spec.newFindings ?? 2);
  add("false-positive", spec.falsePositives ?? 0);
  for (const f of spec.extra ?? []) {
    findings.push(f);
    calls[f.id] = call("false-positive");
  }
  const dir = await writeRun({ ...spec, findings });
  return { dir, calls: { findings: calls } };
}

// Scores several outcome runs together with the fixture labels.
export async function scoreRuns(specs: OutcomeRunSpec[], extraCalls: Record<string, unknown> = {}) {
  const runs = await Promise.all(specs.map(outcomeRun));
  const adjudication = writeAdjudication({
    ...Object.fromEntries(specs.map((s, i) => [s.scanId, runs[i].calls])),
    ...extraCalls,
  });
  return score({ records: runs.map((r) => r.dir), labels: LABELS, adjudication });
}

// Writes an adjudication file and returns its path.
export function writeAdjudication(runs: Record<string, unknown>): string {
  const path = join(tempDir("ai-scans-adj-"), "adjudication.json");
  writeFileSync(path, JSON.stringify({ format: "ai-scan-adjudication/1", runs }, null, 2));
  return path;
}

// A reviewed call with cited reasoning.
export const call = (verdict: string, extra: Record<string, unknown> = {}) => ({
  call: verdict,
  reasoning: "made-up reasoning",
  citations: ["src/routes/search.ts:40-42"],
  reviewed: true,
  ...extra,
});

export const rootCause = (label: string | null, extra: Record<string, unknown> = {}) => ({
  rootCause: label,
  reasoning: "made-up reasoning",
  citations: ["src/routes/search.ts:40-42"],
  reviewed: true,
  ...extra,
});
