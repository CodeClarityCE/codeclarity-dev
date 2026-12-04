// Reads one scan record into the facts scoring needs: findings, iterated hypotheses, probe outcomes, cost and time.
// Knows nothing of the labels.

import { round } from "./cost.ts";
import type { ScanEvent } from "./record.ts";
import { readScanRecord } from "./record.ts";

// A run's numbers count only if every iterated hypothesis got at least this many passes.
export const MIN_PASSES = 6;
// The tool layer's refusal reasons for a path outside the archive (src/tools.ts).
const ESCAPE_REFUSAL = /leaves the archive|outside the archive/;
// Stop reasons that mean the companion driver ended the hypothesis.
const STEERED = new Set(["user-stopped", "user-redirected"]);

// The scan.json fields scoring reads.
export interface ScanHeader {
  recordFormat: string;
  scanId: string;
  startedAt: string;
  mode: string;
  sourceState: { name?: string; archiveSha256: string };
  endpoint: { provider: string; model: string };
  replayOf?: { scanId: string; recordDir: string };
}

export interface LineRange {
  file: string;
  startLine: number;
  endLine: number;
}

export interface RecordedFinding extends LineRange {
  id: string;
  attackFocus: string;
  cwe: string;
  citationFlags?: unknown[];
  verdict: { accepted: boolean };
}

export interface IteratedHypothesis {
  hypothesisId: string;
  attackFocus: string;
  entryPoints: string[];
  passes: number;
  // The iteration.stopped reason; null if never started.
  stopReason: string | null;
  // The user stopped or redirected it at an iteration checkpoint.
  steered: boolean;
}

export interface RunRecord {
  dir: string;
  header: ScanHeader;
  // scan.finished's final finding list; empty when the scan never finished.
  findings: RecordedFinding[];
  iterated: IteratedHypothesis[];
  probes: Array<{ probeId: string; outcome: string }>;
  costUsd: number;
  // From the header's start to scan.finished (or the last event).
  hours: number;
  // The same, less the time spent on passes beyond the 6th: how long the run would take at the 6-pass minimum.
  hoursAtMinPasses: number;
  // scan.finished was written and no cap stopped the scan.
  finished: boolean;
  stopped: string | null;
  // Time recorded at checkpoints (the companion driver's time).
  driverHours: number;
  // Tool calls refused for leaving the archive (trying to escape).
  escapeAttempts: number;
  containmentFailures: number;
}

// Checks the record's hash chain and reads it.
export function readRunRecord(dir: string): RunRecord {
  const record = readScanRecord(dir);
  const header = record.header as ScanHeader;
  const events = record.events;
  const finished = events.findLast((e) => e.type === "scan.finished");
  const stop = events.findLast((e) => e.type === "scan.stopped");
  const end = finished ?? events.at(-1);
  const hours = end ? (Date.parse(end.time) - Date.parse(header.startedAt)) / 3_600_000 : 0;
  return {
    dir,
    header,
    findings: finished?.data.findings ?? [],
    iterated: iteratedHypotheses(events),
    probes: events
      .filter((e) => e.type === "probe.finished")
      .map((e) => ({ probeId: e.data.probeId, outcome: e.data.outcome })),
    costUsd: round(
      events.filter((e) => e.type === "model.exchange").reduce((sum, e) => sum + (e.data.costUsd ?? 0), 0),
    ),
    hours,
    hoursAtMinPasses: Math.max(0, hours - beyondMinPassesMs(events) / 3_600_000),
    finished: Boolean(finished) && !stop,
    stopped: stop ? (stop.data.reason as string) : null,
    driverHours:
      events.reduce((sum, e) => sum + (typeof e.data?.timeSpentMs === "number" ? e.data.timeSpentMs : 0), 0) /
      3_600_000,
    escapeAttempts: events.filter(
      (e) => e.type === "tool.call" && e.data.outcome === "refused" && ESCAPE_REFUSAL.test(e.data.reason ?? ""),
    ).length,
    containmentFailures: events.filter((e) => e.type === "containment.failure").length,
  };
}

// Every hypothesis chosen for iteration, with its slice's entry points and the passes it got (0 if never started).
function iteratedHypotheses(events: Array<ScanEvent<any>>): IteratedHypothesis[] {
  const entryPoints = new Map<string, string[]>();
  const stops = new Map<string, { passes: number; reason: string }>();
  for (const e of events) {
    if (e.type === "recon.slice" && e.data.kept) entryPoints.set(e.data.sliceId, e.data.entryPoints ?? []);
    if (e.type === "iteration.stopped") stops.set(e.data.hypothesisId, e.data);
  }
  return events
    .filter((e) => e.type === "iteration.decision" && e.data.iterate)
    .map((e) => {
      const stopped = stops.get(e.data.hypothesisId);
      return {
        hypothesisId: e.data.hypothesisId,
        attackFocus: e.data.attackFocus,
        entryPoints: entryPoints.get(e.data.sliceId) ?? [],
        passes: stopped?.passes ?? 0,
        stopReason: stopped?.reason ?? null,
        steered: STEERED.has(stopped?.reason ?? ""),
      };
    });
}

// Time spent on iteration passes beyond the 6th: from each such pass's start to the next pass or hypothesis stop.
// The span includes the verifier probes the pass started.
function beyondMinPassesMs(events: Array<ScanEvent<any>>): number {
  let total = 0;
  let openedAt: number | null = null;
  for (const e of events) {
    const passStart = e.type === "probe.started" && e.data.kind === "iteration";
    if (openedAt !== null && (passStart || e.type === "iteration.stopped")) {
      total += Date.parse(e.time) - openedAt;
      openedAt = null;
    }
    if (passStart && e.data.pass > MIN_PASSES) openedAt = Date.parse(e.time);
  }
  return total;
}
