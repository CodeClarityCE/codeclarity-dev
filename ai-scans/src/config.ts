// Scan configuration: loaded from a JSON file, checked, then frozen for the whole scan.

import { readFileSync } from "node:fs";

import type { BudgetConfig } from "./budget.ts";
import { providerOf } from "./providers.ts";

export type ScanMode = "smoke" | "unattended" | "companion" | "brute-force";

export interface Slice {
  id: string;
  title: string;
  entryPoints: string[];
  description?: string;
}

export interface ReconConfig {
  // How many of the ranked slices are kept (8 in the PoC).
  sliceCount: number;
}

export interface IterationConfig {
  // A hypothesis is strong when its likelihood is above this, or Semgrep has a taint finding for its slice and focus.
  likelihoodThreshold: number;
  // Most hypotheses iterated in one scan (10); brute-force mode ignores it.
  maxHypotheses: number;
  // No stop rule ends a hypothesis before passMin passes; passMax ends it.
  passMin: number;
  passMax: number;
  // Stop after this many passes in a row add no new finding (3).
  stopAfterPassesWithNothingNew: number;
}

export interface AnthropicEndpointConfig {
  provider: "anthropic";
  model: string;
  baseUrl: string;
  anthropicVersion: string;
  maxTokens: number;
  effort: "low" | "medium" | "high" | "xhigh" | "max";
  thinkingDisplay: "summarized" | "omitted";
  cacheTtl: "5m" | "1h";
  fallback: "off";
}

// Qwen through Ollama's OpenAI-compatible endpoint. `model` is the custom tag that sets num_ctx.
export interface OllamaEndpointConfig {
  provider: "ollama";
  baseUrl: string;
  model: string;
  baseModel: string;
  // Declared, since Ollama leaves quantization_level empty for some MLX models.
  quantization: string;
  contextLength: number;
  temperature: number;
  topP: number;
  topK: number;
  minP: number;
  seed: number;
  reasoningEffort: "low" | "medium" | "high" | "xhigh" | "max";
  maxTokens: number;
  fallback: "off";
}

export type EndpointConfig = AnthropicEndpointConfig | OllamaEndpointConfig;

export interface Price {
  inputPerMTok: number;
  outputPerMTok: number;
  cacheReadPerMTok: number;
  cacheWritePerMTok: number;
}

export interface ScanConfiguration {
  mode: ScanMode;
  target: {
    name: string;
    repositoryUrl: string;
    commit: string;
    diffSha256: string | null;
    treeHash: string | null;
    // When set, the scan refuses an archive with a different sha256.
    archiveSha256?: string;
  };
  endpoint: EndpointConfig;
  // Template file names, relative to the prompts folder.
  prompts: { system: string; probe: string; recon: string; triage: string; verifier: string; merge: string };
  attackFocusCatalog: string[];
  // A given slice list skips recon (Qwen reuses Opus's); empty means recon proposes the slices.
  slices: Slice[];
  // Only these slice ids are scanned (planted-injection runs); needs a given slice list.
  restrictToSlices?: string[];
  // Smoke only: probe the one given slice for this focus, skipping recon and triage.
  attackFocus?: string;
  recon: ReconConfig;
  iteration: IterationConfig;
  // Recon reads more of the project than other probes, so it may have its own turn limit.
  // reportAtContextTokens: once a turn's input reaches it, the next turn is the probe's last.
  limits: {
    maxToolTurnsPerProbe: number;
    maxToolTurnsPerRecon?: number;
    reportAtContextTokens?: number;
    toolResultMaxBytes: number;
  };
  budget: BudgetConfig;
  priceTable: Record<string, Price>;
}

export function loadConfiguration(path: string): ScanConfiguration {
  const parsed = JSON.parse(readFileSync(path, "utf8")) as ScanConfiguration;
  validateConfiguration(parsed);
  return parsed;
}

export function validateConfiguration(c: ScanConfiguration): void {
  const fail = (msg: string): never => {
    throw new Error(`invalid scan configuration: ${msg}`);
  };
  if (!["smoke", "unattended", "companion", "brute-force"].includes(c.mode)) fail(`unknown mode ${c.mode}`);
  if (!c.target?.repositoryUrl || !c.target?.commit) fail("target needs repositoryUrl and commit");
  if (!c.endpoint?.provider || !c.endpoint?.model) fail("endpoint needs provider and model");
  if (c.endpoint.fallback !== "off") fail("endpoint fallback must be off");
  const provider = providerOf(c.endpoint.provider);
  if (!provider) fail(`unknown endpoint provider ${c.endpoint.provider}`);
  for (const error of provider!.configErrors(c.endpoint)) fail(error);
  for (const key of ["system", "probe", "recon", "triage", "verifier", "merge"] as const)
    if (!c.prompts?.[key]) fail("prompts needs system, probe, recon, triage, verifier and merge");
  if (!Array.isArray(c.attackFocusCatalog) || c.attackFocusCatalog.length === 0) fail("attackFocusCatalog is empty");
  // Triage probes with the open focus.
  if (!c.attackFocusCatalog.includes("open")) fail("attackFocusCatalog needs the open focus");
  if (!c.priceTable?.[c.endpoint.model]) fail(`priceTable has no entry for ${c.endpoint.model}`);
  if (!(c.limits?.maxToolTurnsPerProbe > 0) || !(c.limits?.toolResultMaxBytes > 0)) fail("limits must be positive");
  for (const optional of [c.limits.maxToolTurnsPerRecon, c.limits.reportAtContextTokens])
    if (optional !== undefined && !(optional > 0)) fail("limits must be positive");
  const b = c.budget;
  if (!(b?.runCapUsd > 0) || !(b?.probeReserveUsd > 0) || !(b?.hostedTotalCapUsd > 0))
    fail("budget needs positive runCapUsd, probeReserveUsd and hostedTotalCapUsd");
  if (b.wallClockHours !== undefined && !(b.wallClockHours > 0)) fail("budget.wallClockHours must be positive");
  if (!Array.isArray(c.slices)) fail("slices must be a list (empty to run recon)");
  const ids = new Set(c.slices.map((s) => s.id));
  if (ids.size !== c.slices.length) fail("slice ids must be unique");
  if (!(Number.isInteger(c.recon?.sliceCount) && c.recon.sliceCount > 0)) fail("recon.sliceCount must be positive");
  const it = c.iteration;
  if (!it || !(it.likelihoodThreshold >= 0 && it.likelihoodThreshold <= 1))
    fail("iteration.likelihoodThreshold must be between 0 and 1");
  for (const key of ["maxHypotheses", "passMin", "passMax", "stopAfterPassesWithNothingNew"] as const)
    if (!(Number.isInteger(it[key]) && it[key] > 0)) fail(`iteration.${key} must be a positive integer`);
  if (it.passMin > it.passMax) fail("iteration.passMin is above passMax");
  if (c.restrictToSlices) {
    if (c.slices.length === 0) fail("restrictToSlices needs a given slice list");
    for (const id of c.restrictToSlices) if (!ids.has(id)) fail(`restrictToSlices names unknown slice ${id}`);
  }
  if (c.attackFocus !== undefined && c.mode !== "smoke") fail("attackFocus is for smoke mode only");
  if (c.mode === "smoke") {
    // One slice, one focus, one pass.
    if (c.slices.length > 1) fail("smoke mode takes at most one slice");
    if (c.slices.length === 0 && c.recon.sliceCount !== 1) fail("smoke mode keeps one recon slice");
    if (it.maxHypotheses !== 1 || it.passMax !== 1) fail("smoke mode iterates one hypothesis for one pass");
    if (c.attackFocus !== undefined) {
      if (c.slices.length !== 1) fail("smoke mode with an attackFocus needs one given slice");
      if (!c.attackFocusCatalog.includes(c.attackFocus)) fail("smoke attackFocus is not in the catalog");
    }
  }
}

export function freeze<T>(value: T): T {
  const copy = structuredClone(value);
  const deepFreeze = (v: unknown): void => {
    if (v && typeof v === "object") {
      Object.freeze(v);
      for (const inner of Object.values(v)) deepFreeze(inner);
    }
  };
  deepFreeze(copy);
  return copy;
}
