// The model endpoint seam: the scan module talks to every model through this.

export type ContentBlock =
  | { type: "text"; text: string }
  | { type: "tool_use"; id: string; name: string; input: unknown }
  | { type: "tool_result"; toolUseId: string; content: string; isError: boolean }
  // Opus gives a summary of its reasoning; Qwen gives the raw chain. `raw` is sent back as is.
  | { type: "reasoning"; summary: string; isSummary: boolean; raw?: unknown };

export interface Message {
  role: "user" | "assistant";
  content: ContentBlock[];
}

export interface ToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

export interface ModelRequest {
  system: string;
  messages: Message[];
  tools: ToolDefinition[];
}

export interface Usage {
  inputTokens: number;
  outputTokens: number;
  cacheReadTokens: number;
  cacheWriteTokens: number;
}

export interface HttpRecord {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: unknown;
}

export interface ModelExchange {
  // Exactly what went over the wire; the scan record redacts it before writing.
  request: HttpRecord;
  response: { status: number; headers: Record<string, string>; body: unknown };
  responseId: string | null;
  servingModel: string | null;
  // Normalised: end_turn, tool_use, max_tokens, refusal, error, or the provider's own value.
  stopReason: string | null;
  stopDetails?: unknown;
  content: ContentBlock[];
  usage: Usage;
  latencyMs: number;
  // What the server actually ran with, where it says (Ollama: the context size served).
  served?: Record<string, unknown>;
}

// Pins written into the scan record header. Fallback is always off.
export interface EndpointSettings {
  provider: string;
  model: string;
  fallback: "off";
  [key: string]: unknown;
}

export interface ModelEndpoint {
  settings: EndpointSettings;
  // Values the scan record must never contain, such as API keys.
  secrets: string[];
  send(request: ModelRequest): Promise<ModelExchange>;
}

export const emptyUsage = (): Usage => ({ inputTokens: 0, outputTokens: 0, cacheReadTokens: 0, cacheWriteTokens: 0 });
