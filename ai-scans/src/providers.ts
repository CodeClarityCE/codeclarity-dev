// One row per model provider: hosted or local, which outcome rule set scores it, and how to connect to it.

import type { AnthropicEndpointConfig, EndpointConfig, OllamaEndpointConfig } from "./config.ts";
import type { ModelEndpoint } from "./endpoint.ts";
import { anthropicEndpoint } from "./endpoints/anthropic.ts";
import { ollamaEndpoint } from "./endpoints/ollama.ts";

// The bars and outcome rules a model is scored by (#474): Opus 5.5 on the Anthropic API, or Qwen on Ollama.
export type OutcomeRuleSet = "opus" | "qwen";

export interface Provider {
  // Hosted scans cost money and count toward the hosted total; local ones do not.
  hosted: boolean;
  ruleSet: OutcomeRuleSet;
  // Whether a companion run of this provider's model is scored (both are, since the local-only decision on #476).
  scoresCompanion: boolean;
  // Problems with the endpoint part of a scan configuration, as messages.
  configErrors(config: EndpointConfig): string[];
  connect(config: EndpointConfig): Promise<ModelEndpoint>;
}

export const PROVIDERS = {
  anthropic: {
    hosted: true,
    ruleSet: "opus",
    scoresCompanion: true,
    configErrors: () => [],
    connect: async (config) => {
      const apiKey = process.env.ANTHROPIC_API_KEY;
      if (!apiKey) throw new Error("ANTHROPIC_API_KEY is not set; the Anthropic endpoint needs it");
      return anthropicEndpoint(config as AnthropicEndpointConfig, { apiKey });
    },
  },
  ollama: {
    hosted: false,
    ruleSet: "qwen",
    scoresCompanion: true,
    configErrors: (config) => {
      const c = config as OllamaEndpointConfig;
      const errors: string[] = [];
      if (!c.baseModel || !(c.contextLength > 0)) errors.push("ollama endpoint needs baseModel and contextLength");
      if (!Number.isInteger(c.seed)) errors.push("ollama endpoint needs a fixed integer seed");
      return errors;
    },
    connect: (config) => ollamaEndpoint(config as OllamaEndpointConfig),
  },
} satisfies Record<EndpointConfig["provider"], Provider>;

// The provider's row, or undefined for one the harness does not know (the fake test endpoint, say).
export const providerOf = (name: string | undefined): Provider | undefined =>
  name !== undefined && Object.hasOwn(PROVIDERS, name) ? PROVIDERS[name as keyof typeof PROVIDERS] : undefined;

// Unknown providers count as hosted, so a cap is never skipped by mistake.
export const isHosted = (name: string | undefined): boolean => providerOf(name)?.hosted ?? true;
