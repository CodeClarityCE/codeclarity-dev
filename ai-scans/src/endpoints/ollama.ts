// Qwen on Ollama through its OpenAI-compatible chat completions endpoint, over plain HTTP.

import type { OllamaEndpointConfig } from "../config.ts";
import type { ContentBlock, Message, ModelEndpoint, ModelRequest, ToolDefinition } from "../endpoint.ts";

export interface OllamaOptions {
  fetch?: typeof fetch;
  timeoutMs?: number;
}

// Reads the server's pins first, and refuses a tag that does not set the configured context size.
export async function ollamaEndpoint(
  config: OllamaEndpointConfig,
  options: OllamaOptions = {},
): Promise<ModelEndpoint> {
  const doFetch = options.fetch ?? globalThis.fetch;
  const base = config.baseUrl.replace(/\/$/, "");
  const api = async (path: string, body?: unknown): Promise<any> => {
    const res = await doFetch(`${base}${path}`, {
      method: body === undefined ? "GET" : "POST",
      headers: { "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(60_000),
    });
    if (!res.ok) throw new Error(`Ollama ${path} answered HTTP ${res.status}`);
    return res.json();
  };

  const { version } = await api("/api/version");
  const { models } = await api("/api/tags");
  const tag = models.find((m: any) => m.name === config.model);
  if (!tag)
    throw new Error(
      `Ollama has no model ${config.model}; create it with: node src/cli.ts create-model --config <file>`,
    );
  const baseTag = models.find((m: any) => m.name === config.baseModel);
  const show = await api("/api/show", { model: config.model });
  const parameters = parseParameters(show.parameters ?? "");
  const numCtx = Number(parameters.num_ctx);
  if (numCtx !== config.contextLength) {
    throw new Error(
      `model ${config.model} sets num_ctx ${parameters.num_ctx ?? "none"}, the configuration needs ${config.contextLength}`,
    );
  }
  const details = show.details ?? tag.details ?? {};

  const url = `${base}/v1/chat/completions`;
  let callCounter = 0;
  return {
    settings: {
      provider: "ollama",
      model: config.model,
      modelDigest: tag.digest,
      baseModel: config.baseModel,
      baseModelDigest: baseTag?.digest ?? null,
      baseUrl: config.baseUrl,
      api: "OpenAI-compatible /v1/chat/completions",
      ollamaVersion: version,
      quantization: details.quantization_level || config.quantization,
      quantizationReported: details.quantization_level ?? null,
      runner: details.runner ?? null,
      format: details.format ?? null,
      contextLength: numCtx,
      modelfile: show.modelfile ?? null,
      modelParameters: parameters,
      temperature: config.temperature,
      topP: config.topP,
      topK: config.topK,
      minP: config.minP,
      seed: config.seed,
      thinking: config.reasoningEffort,
      // Qwen returns its raw reasoning, not a summary.
      reasoning: "raw",
      maxTokens: config.maxTokens,
      refusals: "not flagged by Ollama; found during adjudication",
      fallback: "off",
      transport: "plain HTTP, no SDK",
    },
    secrets: [],
    async send(request) {
      const body = buildBody(config, request);
      const headers = { "content-type": "application/json" };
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
          signal: AbortSignal.timeout(options.timeoutMs ?? 60 * 60_000),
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
      const choice = msg.choices?.[0] ?? {};
      const content = parseMessage(choice.message ?? {}, () => `call_${++callCounter}`);
      const hasToolCalls = content.some((b) => b.type === "tool_use");
      const unparsed = toolCallParseError(status, responseBody);
      return {
        request: recorded,
        response: { status, headers: responseHeaders, body: responseBody },
        responseId: msg.id ?? null,
        servingModel: msg.model ?? null,
        stopReason: unparsed
          ? "malformed"
          : status === 200
            ? normaliseStop(choice.finish_reason, hasToolCalls)
            : "error",
        ...(unparsed ? { stopDetails: { reason: `Ollama could not parse the model's tool call: ${unparsed}` } } : {}),
        content,
        usage: {
          inputTokens: msg.usage?.prompt_tokens ?? 0,
          outputTokens: msg.usage?.completion_tokens ?? 0,
          cacheReadTokens: 0,
          cacheWriteTokens: 0,
        },
        latencyMs,
        served: await servedContext(),
      };
    },
  };

  // The context size the loaded model runs with, from /api/ps.
  async function servedContext(): Promise<Record<string, unknown>> {
    try {
      const ps = await api("/api/ps");
      const loaded = (ps.models ?? []).find((m: any) => m.name === config.model || m.model === config.model);
      const contextLength = loaded?.context_length ?? null;
      return { contextLength, matchesConfigured: contextLength === config.contextLength };
    } catch (err) {
      return { contextLength: null, matchesConfigured: false, error: (err as Error).message };
    }
  }
}

// Creates the custom tag that pins num_ctx and Qwen's sampling over the base model.
export async function createModelTag(config: OllamaEndpointConfig, options: OllamaOptions = {}): Promise<unknown> {
  const doFetch = options.fetch ?? globalThis.fetch;
  const res = await doFetch(`${config.baseUrl.replace(/\/$/, "")}/api/create`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(modelTagRequest(config)),
    signal: AbortSignal.timeout(10 * 60_000),
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`Ollama /api/create answered HTTP ${res.status}: ${text}`);
  return JSON.parse(text);
}

export function modelTagRequest(config: OllamaEndpointConfig) {
  return {
    model: config.model,
    from: config.baseModel,
    parameters: {
      num_ctx: config.contextLength,
      temperature: config.temperature,
      top_p: config.topP,
      top_k: config.topK,
      min_p: config.minP,
    },
    stream: false,
  };
}

function buildBody(config: OllamaEndpointConfig, request: ModelRequest) {
  return {
    model: config.model,
    messages: [{ role: "system", content: request.system }, ...request.messages.flatMap(toWireMessages)],
    tools: request.tools.map(toWireTool),
    temperature: config.temperature,
    top_p: config.topP,
    seed: config.seed,
    max_tokens: config.maxTokens,
    reasoning_effort: config.reasoningEffort,
    stream: false,
  };
}

const toWireTool = (t: ToolDefinition) => ({
  type: "function",
  function: { name: t.name, description: t.description, parameters: t.inputSchema },
});

const texts = (blocks: ContentBlock[]) => blocks.flatMap((b) => (b.type === "text" ? [b.text] : [])).join("\n\n");

function toWireMessages(m: Message): Array<Record<string, unknown>> {
  if (m.role === "assistant") {
    const calls = m.content.flatMap((b) =>
      b.type === "tool_use"
        ? [
            {
              id: b.id,
              type: "function",
              // Unparseable arguments are kept as the string the model sent.
              function: { name: b.name, arguments: typeof b.input === "string" ? b.input : JSON.stringify(b.input) },
            },
          ]
        : [],
    );
    const reasoning = m.content.flatMap((b) => (b.type === "reasoning" ? [b.summary] : [])).join("\n");
    return [
      {
        role: "assistant",
        content: texts(m.content),
        ...(reasoning ? { reasoning } : {}),
        ...(calls.length ? { tool_calls: calls } : {}),
      },
    ];
  }
  const tools = m.content.flatMap((b) =>
    b.type === "tool_result" ? [{ role: "tool", tool_call_id: b.toolUseId, content: b.content }] : [],
  );
  const text = texts(m.content);
  return text ? [...tools, { role: "user", content: text }] : tools;
}

function parseMessage(message: Record<string, any>, nextId: () => string): ContentBlock[] {
  const blocks: ContentBlock[] = [];
  const reasoning = message.reasoning ?? message.reasoning_content;
  if (reasoning) blocks.push({ type: "reasoning", summary: reasoning, isSummary: false });
  if (message.content) blocks.push({ type: "text", text: message.content });
  for (const call of message.tool_calls ?? []) {
    const raw = call.function?.arguments;
    let input: unknown = raw;
    if (typeof raw === "string") {
      try {
        input = JSON.parse(raw);
      } catch {
        input = raw;
      }
    }
    blocks.push({ type: "tool_use", id: call.id || nextId(), name: call.function?.name ?? "", input });
  }
  return blocks;
}

// Ollama answers HTTP 500 with its parser's message when it cannot read the tool call the model wrote.
const TOOL_CALL_PARSE_ERROR = /^(XML syntax error on line \d+: |error parsing tool call)/;

function toolCallParseError(status: number, body: unknown): string | null {
  if (status !== 500 || !body || typeof body !== "object") return null;
  const error = (body as { error?: unknown }).error;
  const message = typeof error === "string" ? error : (error as { message?: unknown } | undefined)?.message;
  return typeof message === "string" && TOOL_CALL_PARSE_ERROR.test(message) ? message : null;
}

function normaliseStop(reason: string | undefined, hasToolCalls: boolean): string | null {
  if (hasToolCalls) return "tool_use";
  if (reason === "stop") return "end_turn";
  if (reason === "length") return "max_tokens";
  return reason ?? null;
}

// Parses /api/show `parameters`: one "name value" per line, repeated names collected.
function parseParameters(text: string): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  for (const line of text.split("\n")) {
    const match = line.trim().match(/^(\S+)\s+(.*)$/);
    if (!match) continue;
    const [, key, value] = match;
    const prev = out[key];
    out[key] = prev === undefined ? value : [...(Array.isArray(prev) ? prev : [prev]), value];
  }
  return out;
}
