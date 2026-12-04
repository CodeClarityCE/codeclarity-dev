// What every stage of a scan shares. Stages only touch the world through this.

import type { ScanConfiguration } from "../config.ts";
import type { CheckpointDriver } from "../driver.ts";
import type { ModelEndpoint, Usage } from "../endpoint.ts";
import type { PromptTemplate } from "../prompts.ts";
import type { ScanRecordWriter } from "../record.ts";
import type { Toolbox } from "../tools.ts";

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

export interface ScanContext {
  config: ScanConfiguration;
  endpoint: ModelEndpoint;
  driver: CheckpointDriver;
  record: ScanRecordWriter;
  toolbox: Toolbox;
  templates: Record<string, PromptTemplate>;
  spend: Spend;
  containment: Containment;
  nextProbeId(): string;
}
