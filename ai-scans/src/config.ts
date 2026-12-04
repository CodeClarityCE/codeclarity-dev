// Scan configuration: loaded from a JSON file, checked, then frozen for the whole scan.

import { readFileSync } from "node:fs";

import type { BudgetConfig } from "./budget.ts";

export type ScanMode = "smoke" | "unattended" | "companion" | "brute-force";

export interface Slice {
  id: string;
  title: string;
  entryPoints: string[];
  description?: string;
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
  prompts: { system: string; probe: string };
  attackFocusCatalog: string[];
  slices: Slice[];
  attackFocus?: string;
  limits: { maxToolTurnsPerProbe: number; toolResultMaxBytes: number };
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
  if (c.endpoint.provider === "ollama") {
    if (!c.endpoint.baseModel || !(c.endpoint.contextLength > 0))
      fail("ollama endpoint needs baseModel and contextLength");
    if (!Number.isInteger(c.endpoint.seed)) fail("ollama endpoint needs a fixed integer seed");
  }
  if (!c.prompts?.system || !c.prompts?.probe) fail("prompts needs system and probe");
  if (!Array.isArray(c.attackFocusCatalog) || c.attackFocusCatalog.length === 0) fail("attackFocusCatalog is empty");
  if (!c.priceTable?.[c.endpoint.model]) fail(`priceTable has no entry for ${c.endpoint.model}`);
  if (!(c.limits?.maxToolTurnsPerProbe > 0) || !(c.limits?.toolResultMaxBytes > 0)) fail("limits must be positive");
  const b = c.budget;
  if (!(b?.runCapUsd > 0) || !(b?.probeReserveUsd > 0) || !(b?.hostedTotalCapUsd > 0))
    fail("budget needs positive runCapUsd, probeReserveUsd and hostedTotalCapUsd");
  if (b.wallClockHours !== undefined && !(b.wallClockHours > 0)) fail("budget.wallClockHours must be positive");
  if (c.mode === "smoke") {
    if (c.slices?.length !== 1) fail("smoke mode takes exactly one slice");
    if (!c.attackFocus || !c.attackFocusCatalog.includes(c.attackFocus))
      fail("smoke mode needs an attackFocus from the catalog");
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
