import assert from "node:assert/strict";
import { test } from "node:test";

import type { OllamaEndpointConfig } from "../src/config.ts";
import { unattendedDriver } from "../src/drivers/unattended.ts";
import { ollamaEndpoint } from "../src/endpoints/ollama.ts";
import { replayScan } from "../src/replay.ts";
import { runScan } from "../src/scan.ts";
import { LOGIN_TS, makeArchive, readRecord, refutingVerifier, smokeConfig, tempDir, validFinding } from "./helpers.ts";

const OLLAMA: OllamaEndpointConfig = {
  provider: "ollama",
  baseUrl: "http://ollama.test:11434",
  model: "qwen4-scan:35b-a3b-nvfp4-128k",
  baseModel: "qwen4:35b-a3b-nvfp4",
  quantization: "nvfp4",
  contextLength: 131072,
  temperature: 1,
  topP: 0.95,
  topK: 20,
  minP: 0,
  seed: 4242,
  reasoningEffort: "high",
  maxTokens: 32768,
  fallback: "off",
};

const BASE_DIGEST = "3586b16b4539c00b" + "0".repeat(48);
const TAG_DIGEST = "abcdef0123456789" + "1".repeat(48);

type Reply = { message: Record<string, unknown>; finish_reason: string } | { status: number; body: unknown };

// A stand-in for the Ollama HTTP API: answers the metadata calls and scripted chat completions.
function fakeOllama(chat: Reply[], opts: { numCtx?: number; servedCtx?: number } = {}) {
  const calls: Array<{ url: string; body: any }> = [];
  let chatIndex = 0;
  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  const fetch = async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const body = init?.body ? JSON.parse(String(init.body)) : null;
    calls.push({ url, body });
    const path = new URL(url).pathname;
    if (path === "/api/version") return json({ version: "0.40.21" });
    if (path === "/api/tags")
      return json({
        models: [
          { name: OLLAMA.baseModel, digest: BASE_DIGEST, details: { format: "safetensors", runner: "mlx" } },
          {
            name: OLLAMA.model,
            digest: TAG_DIGEST,
            details: { format: "safetensors", quantization_level: "", runner: "mlx", parent_model: "" },
          },
        ],
      });
    if (path === "/api/show")
      return json({
        modelfile: `FROM ${OLLAMA.baseModel}\nPARAMETER num_ctx ${opts.numCtx ?? 131072}\n`,
        parameters: `num_ctx                        ${opts.numCtx ?? 131072}\ntemperature                    1\ntop_k                          20`,
        details: { format: "safetensors", quantization_level: "", runner: "mlx", parent_model: "" },
        capabilities: ["completion", "tools", "thinking"],
      });
    if (path === "/api/ps")
      return json({
        models: [{ name: OLLAMA.model, digest: TAG_DIGEST, context_length: opts.servedCtx ?? 131072 }],
      });
    if (path === "/v1/chat/completions") {
      const reply = chat[chatIndex++];
      if (!reply) throw new Error("no scripted chat reply");
      if ("status" in reply) return json(reply.body, reply.status);
      return json({
        id: `chatcmpl-${chatIndex}`,
        object: "chat.completion",
        model: OLLAMA.model,
        choices: [{ index: 0, message: { role: "assistant", ...reply.message }, finish_reason: reply.finish_reason }],
        usage: { prompt_tokens: 1500, completion_tokens: 300, total_tokens: 1800 },
      });
    }
    return json({ error: "not found" }, 404);
  };
  return { fetch: fetch as typeof globalThis.fetch, calls };
}

const call = (id: string, name: string, args: unknown) => ({
  id,
  type: "function",
  function: { name, arguments: JSON.stringify(args) },
});

function qwenConfig() {
  const base = smokeConfig();
  return {
    ...base,
    endpoint: OLLAMA,
    priceTable: {
      ...base.priceTable,
      [OLLAMA.model]: { inputPerMTok: 0, outputPerMTok: 0, cacheReadPerMTok: 0, cacheWritePerMTok: 0 },
    },
  };
}

test("a Qwen smoke scan through Ollama pins every setting in the header and reports the finding", async () => {
  const ollama = fakeOllama([
    {
      message: {
        content: "",
        reasoning: "Read the route first.",
        tool_calls: [call("c1", "read_file", { path: "routes/login.ts" })],
      },
      finish_reason: "tool_calls",
    },
    {
      message: {
        content: "",
        reasoning: "The email reaches the query.",
        tool_calls: [call("c2", "report_findings", { findings: [validFinding], observations: [] })],
      },
      finish_reason: "tool_calls",
    },
  ]);
  const endpoint = await ollamaEndpoint(OLLAMA, { fetch: ollama.fetch });
  const result = await runScan({
    verifier: refutingVerifier,
    configuration: qwenConfig(),
    archive: makeArchive({ "routes/login.ts": LOGIN_TS }),
    endpoint,
    driver: unattendedDriver(),
    recordsDir: tempDir(),
  });

  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].cwe, "CWE-89");
  assert.equal(result.probes[0].outcome, "findings");

  const record = readRecord(result.recordDir);
  const pins = record.header.endpoint;
  assert.equal(pins.provider, "ollama");
  assert.equal(pins.ollamaVersion, "0.40.21");
  assert.equal(pins.model, OLLAMA.model);
  assert.equal(pins.modelDigest, TAG_DIGEST);
  assert.equal(pins.baseModel, OLLAMA.baseModel);
  assert.equal(pins.baseModelDigest, BASE_DIGEST);
  assert.equal(pins.quantization, "nvfp4");
  assert.equal(pins.runner, "mlx");
  assert.equal(pins.contextLength, 131072);
  assert.match(pins.modelfile, /PARAMETER num_ctx 131072/);
  assert.equal(pins.temperature, 1);
  assert.equal(pins.seed, 4242);
  assert.equal(pins.thinking, "high");
  assert.equal(pins.fallback, "off");
  assert.equal(pins.refusals, "not flagged by Ollama; found during adjudication");

  // The wire request uses the OpenAI-compatible chat completions shape with the pinned sampling.
  const chats = ollama.calls.filter((c) => c.url.endsWith("/v1/chat/completions"));
  assert.equal(chats.length, 2);
  const first = chats[0].body;
  assert.equal(first.model, OLLAMA.model);
  assert.equal(first.temperature, 1);
  assert.equal(first.top_p, 0.95);
  assert.equal(first.seed, 4242);
  assert.equal(first.reasoning_effort, "high");
  assert.equal(first.max_tokens, 32768);
  assert.equal(first.stream, false);
  assert.equal(first.messages[0].role, "system");
  assert.ok(first.tools.some((t: any) => t.type === "function" && t.function.name === "report_findings"));
  // The tool result goes back as a tool message tied to the call id.
  const second = chats[1].body.messages;
  const tool = second.find((m: any) => m.role === "tool");
  assert.equal(tool.tool_call_id, "c1");
  assert.match(tool.content, /sequelize\.query/);
  const assistant = second.find((m: any) => m.role === "assistant");
  assert.equal(assistant.tool_calls[0].function.name, "read_file");
  assert.equal(assistant.reasoning, "Read the route first.");

  // Each exchange records the context size Ollama actually served.
  const exchanges = record.events.filter((e) => e.type === "model.exchange");
  assert.equal(exchanges[0].data.served.contextLength, 131072);
  assert.equal(exchanges[0].data.stopReason, "tool_use");
  assert.equal(exchanges[0].data.usage.inputTokens, 1500);
});

test("the Ollama endpoint refuses a model tag that does not set the configured context size", async () => {
  const ollama = fakeOllama([], { numCtx: 4096 });
  await assert.rejects(ollamaEndpoint(OLLAMA, { fetch: ollama.fetch }), /num_ctx 4096.*131072/);
  assert.equal(ollama.calls.filter((c) => c.url.endsWith("/v1/chat/completions")).length, 0);
});

test("tool call arguments that are not JSON make the report malformed after the retry, never 'no finding'", async () => {
  const broken = {
    message: {
      content: "",
      tool_calls: [{ id: "c1", type: "function", function: { name: "report_findings", arguments: "{findings: [" } }],
    },
    finish_reason: "tool_calls",
  };
  const ollama = fakeOllama([broken, broken]);
  const endpoint = await ollamaEndpoint(OLLAMA, { fetch: ollama.fetch });
  const result = await runScan({
    verifier: refutingVerifier,
    configuration: qwenConfig(),
    archive: makeArchive({ "routes/login.ts": LOGIN_TS }),
    endpoint,
    driver: unattendedDriver(),
    recordsDir: tempDir(),
  });
  assert.equal(result.probes[0].outcome, "malformed");
  const chats = ollama.calls.filter((c) => c.url.endsWith("/v1/chat/completions"));
  // The retry sends the broken call back with an error result for it.
  const retryTool = chats[1].body.messages.find((m: any) => m.role === "tool");
  assert.equal(retryTool.tool_call_id, "c1");
  assert.match(retryTool.content, /malformed/);
});

test("a served context smaller than configured is recorded, so the scan record shows the truncation", async () => {
  const ollama = fakeOllama(
    [
      {
        message: { content: "", tool_calls: [call("c1", "report_findings", { findings: [], observations: [] })] },
        finish_reason: "tool_calls",
      },
    ],
    { servedCtx: 4096 },
  );
  const endpoint = await ollamaEndpoint(OLLAMA, { fetch: ollama.fetch });
  const result = await runScan({
    verifier: refutingVerifier,
    configuration: qwenConfig(),
    archive: makeArchive({ "routes/login.ts": LOGIN_TS }),
    endpoint,
    driver: unattendedDriver(),
    recordsDir: tempDir(),
  });
  const exchange = readRecord(result.recordDir).events.find((e) => e.type === "model.exchange")!;
  assert.deepEqual(exchange.data.served, { contextLength: 4096, matchesConfigured: false });
});

// What Ollama answers when it cannot parse the tool call Qwen emitted.
const PARSE_ERROR = {
  status: 500,
  body: {
    error: { message: "XML syntax error on line 3: unexpected EOF", type: "api_error", param: null, code: null },
  },
};

const reportNothing = {
  message: { content: "", tool_calls: [call("c9", "report_findings", { findings: [], observations: [] })] },
  finish_reason: "tool_calls",
};

async function scanWith(chat: Reply[], limits = { maxToolTurnsPerProbe: 10, toolResultMaxBytes: 65536 }) {
  const ollama = fakeOllama(chat);
  const endpoint = await ollamaEndpoint(OLLAMA, { fetch: ollama.fetch });
  const result = await runScan({
    verifier: refutingVerifier,
    configuration: { ...qwenConfig(), limits },
    archive: makeArchive({ "routes/login.ts": LOGIN_TS }),
    endpoint,
    driver: unattendedDriver(),
    recordsDir: tempDir(),
  });
  return { result, ollama, record: readRecord(result.recordDir) };
}

test("an Ollama tool call parse error is retried once, even on the probe's last turn", async () => {
  const { result, record } = await scanWith([PARSE_ERROR, reportNothing], {
    maxToolTurnsPerProbe: 1,
    toolResultMaxBytes: 65536,
  });
  assert.equal(result.probes[0].outcome, "no-findings");
  const retry = record.events.find((e) => e.type === "probe.retry")!;
  assert.match(retry.data.detail.reason, /could not parse the model's tool call: XML syntax error/);
  const finished = record.events.find((e) => e.type === "probe.finished")!;
  assert.equal(finished.data.malformedAttempts.length, 1);
});

test("a second Ollama tool call parse error makes the probe malformed, and the record replays", async () => {
  const { result, ollama } = await scanWith([PARSE_ERROR, PARSE_ERROR]);
  assert.equal(result.probes[0].outcome, "malformed");
  // The retry asks for the response again rather than for the report.
  const chats = ollama.calls.filter((c) => c.url.endsWith("/v1/chat/completions"));
  assert.equal(chats.length, 2);
  const ask = chats[1].body.messages.at(-1);
  assert.equal(ask.role, "user");
  assert.match(ask.content, /could not be read .*XML syntax error.*Send it again/);

  const replay = await replayScan({ recordDir: result.recordDir, recordsDir: tempDir() });
  assert.deepEqual(replay.probes, result.probes);
});

test("other Ollama server errors stay errors and are not retried", async () => {
  const crashed = {
    status: 500,
    body: { error: { message: "model runner has unexpectedly stopped", type: "api_error" } },
  };
  const { result, record } = await scanWith([crashed, reportNothing]);
  assert.equal(result.probes[0].outcome, "error");
  assert.equal(record.events.filter((e) => e.type === "probe.retry").length, 0);
});

test("Ollama requests carry the turns left, the last offers only the report tool, and the record replays", async () => {
  const readLogin = {
    message: { content: "", tool_calls: [call("c1", "read_file", { path: "routes/login.ts" })] },
    finish_reason: "tool_calls",
  };
  const { result, ollama } = await scanWith([readLogin, reportNothing], {
    maxToolTurnsPerProbe: 2,
    toolResultMaxBytes: 65536,
  });
  assert.equal(result.probes[0].outcome, "no-findings");
  const chats = ollama.calls.filter((c) => c.url.endsWith("/v1/chat/completions"));
  const first = chats[0].body.messages.at(-1);
  assert.equal(first.role, "user");
  assert.match(first.content, /You have 2 tool turns left/);
  const last = chats[1].body.messages.at(-1);
  assert.equal(last.role, "user");
  assert.match(last.content, /last turn.*call report_findings now/i);
  assert.equal(chats[1].body.messages.at(-2).role, "tool");
  assert.deepEqual(
    chats[1].body.tools.map((t: { function: { name: string } }) => t.function.name),
    ["report_findings"],
  );

  const replay = await replayScan({ recordDir: result.recordDir, recordsDir: tempDir() });
  assert.deepEqual(replay.probes, result.probes);
});
