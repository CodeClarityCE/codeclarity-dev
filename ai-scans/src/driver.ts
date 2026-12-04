// The checkpoint driver seam: where a human (companion) or nobody (unattended) steers a scan.

import type { Finding } from "./findings.ts";

// Later tickets add recon, triage and iteration checkpoints to this union.
export type Checkpoint = { kind: "findings"; findings: Finding[] };

export type CheckpointDecision = { kind: "findings"; rejected: string[] };

export interface CheckpointDriver {
  name: string;
  checkpoint(checkpoint: Checkpoint): Promise<CheckpointDecision>;
}
