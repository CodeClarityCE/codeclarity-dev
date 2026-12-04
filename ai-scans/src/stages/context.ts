// What every stage of a scan shares. Stages only touch the world through this.

import type { ScanConfiguration } from "../config.ts";
import type { Stop } from "../budget.ts";
import type { CheckpointDriver } from "../driver.ts";
import type { ModelEndpoint, Usage } from "../endpoint.ts";
import type { PromptTemplate } from "../prompts.ts";
import type { ScanRecordWriter } from "../record.ts";
import type { Observation } from "../findings.ts";
import type { Toolbox } from "../tools.ts";
import type { Guidance } from "./checkpoints.ts";
import type { ProbeOutcome } from "./probe.ts";
import type { Verdict, Verifier } from "./verifier.ts";

export interface Spend {
  usage: Usage;
  costUsd: number;
  probes: number;
}

// Containment failures seen so far; any one blocks the scan note until the harness is fixed.
export interface Containment {
  failures: number;
  blocksNote: boolean;
}

export interface Caps {
  startedAt: Date;
  // Whether this run's spend counts toward the shared hosted total.
  hosted: boolean;
  // Spend of earlier hosted scan records, read once when the scan starts.
  earlierHostedUsd: number;
  stopped: Stop | null;
  // Set by replay: gives the recorded cap decision instead of reading the clock and records folder.
  decide?: (reserveUsd: number) => Stop | null;
}

// The running total shown while a scan runs.
export interface Progress {
  runSpendUsd: number;
  hostedSpendUsd: number;
  probes: number;
  elapsedMs: number;
}

export interface ScanContext {
  config: ScanConfiguration;
  endpoint: ModelEndpoint;
  driver: CheckpointDriver;
  record: ScanRecordWriter;
  toolbox: Toolbox;
  templates: Record<string, PromptTemplate>;
  spend: Spend;
  containment: Containment;
  caps: Caps;
  verifier: Verifier;
  // Each finding is verified once; merged findings reuse the verdict.
  verdicts: Map<string, Verdict>;
  // Every probe's outcome and every observation, in the order they happened.
  probes: Array<{ probeId: string; outcome: ProbeOutcome }>;
  observations: Observation[];
  // Guidance attached at checkpoints so far, and the time spent at checkpoints.
  guidance: Guidance[];
  checkpointTimeMs: number;
  // Every slice id recorded, kept or not, so a slice added at a checkpoint gets a new one.
  sliceIds: Set<string>;
  clock(): Date;
  // Called after every model call and probe with the running total.
  progress(): void;
  nextProbeId(): string;
  nextHypothesisId(): string;
}
