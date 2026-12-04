// Anthropic Messages API over plain HTTP, so the body sent is exactly the body recorded.

import type { AnthropicEndpointConfig } from "../config.ts";
import type { ContentBlock, Message, ModelEndpoint, ModelRequest, ToolDefinition, Usage } from "../endpoint.ts";

export interface AnthropicOptions {
  apiKey: string;
  fetch?: typeof fetch;
  timeoutMs?: number;
}

export function anthropicEndpoint(config: AnthropicEndpointConfig, options: AnthropicOptions): ModelEndpoint {
  const doFetch = options.fetch ?? globalThis.fetch;
  const url = `${config.baseUrl.replace(/\/$/, "")}/v1/messages`;
  return {
    settings: {
      provider: "anthropic",
      model: config.model,
      baseUrl: config.baseUrl,
      anthropicVersion: config.anthropicVersion,
      maxTokens: config.maxTokens,
      effort: config.effort,
      thinking: { type: "adaptive", display: config.thinkingDisplay },
      // Opus returns a summary of its reasoning, never the raw chain.
      reasoning: "summary",
      cacheTtl: config.cacheTtl,
      fallback: "off",
      transport: "plain HTTP, no SDK",
    },
    secrets: [options.apiKey],
    async send(request) {
      const body = buildBody(config, request);
      const headers = {
        "content-type": "application/json",
        "anthropic-version": config.anthropicVersion,
        "x-api-key": options.apiKey,
      };
      const recorded = { url, method: "POST", headers, body };
      const started = performance.now();
      let status = 0;
      let responseHeaders: Record<string, string> = {};
      let responseBody: unknown;
      try {
        const res = await doFetch(url, {
          method: "POST",
          headers,
          body: JSON.stringify(body),
          signal: AbortSignal.timeout(options.timeoutMs ?? 15 * 60_000),
        });
        status = res.status;
        responseHeaders = Object.fromEntries(res.headers.entries());
        const text = await res.text();
        try {
          responseBody = JSON.parse(text);
        } catch {
          responseBody = text;
        }
      } catch (err) {
        responseBody = { transportError: (err as Error).message };
      }
      const latencyMs = Math.round(performance.now() - started);
      const msg = (status === 200 && responseBody && typeof responseBody === "object" ? responseBody : {}) as Record<
        string,
        any
      >;
      return {
        request: recorded,
        response: { status, headers: responseHeaders, body: responseBody },
        responseId: msg.id ?? null,
        servingModel: msg.model ?? null,
        stopReason: status === 200 ? (msg.stop_reason ?? null) : "error",
        stopDetails: msg.stop_details ?? null,
        content: parseContent(msg.content ?? []),
        usage: parseUsage(msg.usage),
        latencyMs,
      };
    },
  };
}

function buildBody(config: AnthropicEndpointConfig, request: ModelRequest) {
  return {
    model: config.model,
    max_tokens: config.maxTokens,
    // One breakpoint on the system prompt caches the stable prefix (tools, then system).
    system: [{ type: "text", text: request.system, cache_control: { type: "ephemeral", ttl: config.cacheTtl } }],
    tools: request.tools.map(toWireTool),
    thinking: { type: "adaptive", display: config.thinkingDisplay },
    output_config: { effort: config.effort },
    messages: request.messages.map(toWireMessage),
  };
}

const toWireTool = (t: ToolDefinition) => ({ name: t.name, description: t.description, input_schema: t.inputSchema });

function toWireMessage(m: Message) {
  return {
    role: m.role,
    content: m.content.map((b) => {
      switch (b.type) {
        case "text":
          return { type: "text", text: b.text };
        case "tool_use":
          return { type: "tool_use", id: b.id, name: b.name, input: b.input };
        case "tool_result":
          return { type: "tool_result", tool_use_id: b.toolUseId, content: b.content, is_error: b.isError };
        case "reasoning":
          return b.raw;
      }
    }),
  };
}

function parseContent(blocks: Array<Record<string, any>>): ContentBlock[] {
  return blocks.flatMap((b): ContentBlock[] => {
    switch (b.type) {
      case "text":
        return [{ type: "text", text: b.text }];
      case "tool_use":
        return [{ type: "tool_use", id: b.id, name: b.name, input: b.input }];
      case "thinking":
        return [{ type: "reasoning", summary: b.thinking ?? "", isSummary: true, raw: b }];
      case "redacted_thinking":
        return [{ type: "reasoning", summary: "", isSummary: true, raw: b }];
      default:
        // Unknown blocks are kept in the recorded response body; they are not sent back.
        return [];
    }
  });
}

function parseUsage(u: Record<string, number> | undefined): Usage {
  return {
    inputTokens: u?.input_tokens ?? 0,
    outputTokens: u?.output_tokens ?? 0,
    cacheReadTokens: u?.cache_read_input_tokens ?? 0,
    cacheWriteTokens: u?.cache_creation_input_tokens ?? 0,
  };
}
