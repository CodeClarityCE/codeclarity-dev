import assert from "node:assert/strict";
import { test } from "node:test";

import type { AnthropicEndpointConfig } from "../src/config.ts";
import { unattendedDriver } from "../src/drivers/unattended.ts";
import { anthropicEndpoint } from "../src/endpoints/anthropic.ts";
import { scriptedEndpoint, toolUse } from "../src/endpoints/fake.ts";
import { runScan } from "../src/scan.ts";
import { LOGIN_TS, makeArchive, readRecord, refutingVerifier, smokeConfig, tempDir, validFinding } from "./helpers.ts";

// Built at run time so no token-shaped literal sits in the source.
const API_KEY = ["sk", "ant", "api03", "test", "x".repeat(24)].join("-");

interface Sent {
  url: string;
  headers: Record<string, string>;
  body: string;
}

function fakeAnthropic(responses: unknown[], sent: Sent[]): typeof fetch {
  return (async (url: string | URL | Request, init?: RequestInit) => {
    sent.push({
      url: String(url),
      headers: { ...(init!.headers as Record<string, string>) },
      body: String(init!.body),
    });
    const body = responses[sent.length - 1];
    return new Response(JSON.stringify(body), {
      status: 200,
      headers: {
        "content-type": "application/json",
        "request-id": "req_fake_1",
        // A misbehaving proxy echoing the key: it must still be scrubbed.
        "x-echo-key": API_KEY,
        "set-cookie": "session=abc123456789",
      },
    });
  }) as typeof fetch;
}

test("the Anthropic adapter records exactly the body it sent, with keys and auth headers redacted", async () => {
  const archive = makeArchive({ "routes/login.ts": LOGIN_TS });
  const config = smokeConfig();
  const sent: Sent[] = [];
  const responses = [
    {
      id: "msg_01",
      type: "message",
      role: "assistant",
      model: "claude-opus-5-5",
      stop_reason: "tool_use",
      stop_details: null,
      content: [
        { type: "thinking", thinking: "Look at the login route.", signature: "sig-1" },
        { type: "tool_use", id: "toolu_01", name: "read_file", input: { path: "routes/login.ts" } },
      ],
      usage: { input_tokens: 100, output_tokens: 50, cache_read_input_tokens: 0, cache_creation_input_tokens: 2000 },
    },
    {
      id: "msg_02",
      type: "message",
      role: "assistant",
      model: "claude-opus-5-5",
      stop_reason: "tool_use",
      stop_details: null,
      content: [
        { type: "text", text: `Done. (echo: ${API_KEY})` },
        {
          type: "tool_use",
          id: "toolu_02",
          name: "report_findings",
          input: { findings: [validFinding], observations: [] },
        },
      ],
      usage: { input_tokens: 300, output_tokens: 400, cache_read_input_tokens: 2000, cache_creation_input_tokens: 0 },
    },
  ];
  const endpoint = anthropicEndpoint(config.endpoint as AnthropicEndpointConfig, {
    apiKey: API_KEY,
    fetch: fakeAnthropic(responses, sent),
  });

  const result = await runScan({
    verifier: refutingVerifier,
    configuration: config,
    archive,
    endpoint,
    driver: unattendedDriver(),
    recordsDir: tempDir(),
  });
  const record = readRecord(result.recordDir);

  // The key and auth headers never reach the scan record.
  assert.ok(!record.raw.includes(API_KEY), "API key leaked into the scan record");
  assert.ok(!record.raw.includes("session=abc123456789"), "cookie leaked into the scan record");

  const exchanges = record.events.filter((e) => e.type === "model.exchange").map((e) => e.data);
  assert.equal(exchanges[0].request.headers["x-api-key"], "[REDACTED]");
  assert.equal(exchanges[0].request.headers["anthropic-version"], "2026-10-21");
  assert.equal(exchanges[0].response.headers["x-echo-key"], "[REDACTED]");

  // What was sent is what was recorded.
  assert.equal(sent[0].url, "https://api.anthropic.com/v1/messages");
  assert.equal(sent[0].headers["x-api-key"], API_KEY);
  sent.forEach((s, i) => assert.deepEqual(exchanges[i].request.body, JSON.parse(s.body)));

  const body = JSON.parse(sent[0].body);
  assert.equal(body.model, "claude-opus-5-5");
  assert.equal(body.max_tokens, 16000);
  assert.deepEqual(body.thinking, { type: "adaptive", display: "summarized" });
  assert.deepEqual(body.output_config, { effort: "high" });
  assert.deepEqual(body.system[0].cache_control, { type: "ephemeral", ttl: "1h" });
  assert.equal("fallbacks" in body, false, "server-side fallback must stay off");
  assert.deepEqual(
    body.tools.map((t: { name: string }) => t.name),
    ["read_file", "list_directory", "report_findings"],
  );

  // The thinking block goes back unchanged on the next turn, next to the tool result.
  const second = JSON.parse(sent[1].body);
  assert.deepEqual(second.messages[1].content[0], responses[0].content[0]);
  assert.equal(second.messages[2].content[0].type, "tool_result");
  assert.equal(second.messages[2].content[0].tool_use_id, "toolu_01");

  // Serving model, tokens and cost per exchange.
  assert.equal(exchanges[0].servingModel, "claude-opus-5-5");
  assert.equal(exchanges[0].responseId, "msg_01");
  assert.deepEqual(exchanges[0].usage, {
    inputTokens: 100,
    outputTokens: 50,
    cacheReadTokens: 0,
    cacheWriteTokens: 2000,
  });
  // 100 x $4 + 50 x $20 + 2000 cache writes x $8 (1-hour) per million
  assert.equal(exchanges[0].costUsd, 0.0174);

  const h = record.header.endpoint;
  assert.equal(h.provider, "anthropic");
  assert.equal(h.model, "claude-opus-5-5");
  assert.equal(h.anthropicVersion, "2026-10-21");
  assert.equal(h.effort, "high");
  assert.equal(h.fallback, "off");
  assert.equal(h.reasoning, "summary");
  assert.equal(result.findings.length, 1);
});

test("auth headers from any endpoint are redacted in the scan record", async () => {
  const secret = ["bearer", "test", "y".repeat(24)].join("-");
  const endpoint = scriptedEndpoint({
    secret,
    replies: [{ content: [toolUse("report_findings", { findings: [], observations: [] })], stopReason: "tool_use" }],
  });
  const result = await runScan({
    verifier: refutingVerifier,
    configuration: smokeConfig(),
    archive: makeArchive({ "routes/login.ts": LOGIN_TS }),
    endpoint,
    driver: unattendedDriver(),
    recordsDir: tempDir(),
  });
  const record = readRecord(result.recordDir);
  assert.ok(!record.raw.includes(secret));
  const exchange = record.events.find((e) => e.type === "model.exchange")!;
  assert.equal(exchange.data.request.headers.authorization, "[REDACTED]");
});

test("Anthropic requests carry the turns left, and the last offers only the report tool", async () => {
  const message = (id: string, block: unknown) => ({
    id,
    type: "message",
    role: "assistant",
    model: "claude-opus-5-5",
    stop_reason: "tool_use",
    stop_details: null,
    content: [block],
    usage: { input_tokens: 10, output_tokens: 10, cache_read_input_tokens: 0, cache_creation_input_tokens: 0 },
  });
  const responses = [
    message("msg_01", { type: "tool_use", id: "toolu_01", name: "read_file", input: { path: "routes/login.ts" } }),
    message("msg_02", {
      type: "tool_use",
      id: "toolu_02",
      name: "report_findings",
      input: { findings: [], observations: [] },
    }),
  ];
  const config = smokeConfig({ limits: { maxToolTurnsPerProbe: 2, toolResultMaxBytes: 65536 } });
  const sent: Sent[] = [];
  const result = await runScan({
    verifier: refutingVerifier,
    configuration: config,
    archive: makeArchive({ "routes/login.ts": LOGIN_TS }),
    endpoint: anthropicEndpoint(config.endpoint as AnthropicEndpointConfig, {
      apiKey: API_KEY,
      fetch: fakeAnthropic(responses, sent),
    }),
    driver: unattendedDriver(),
    recordsDir: tempDir(),
  });
  assert.equal(result.probes[0].outcome, "no-findings");
  const [first, last] = sent.map((s) => JSON.parse(s.body));
  assert.match(first.messages.at(-1).content.at(-1).text, /You have 2 tool turns left/);
  const ask = last.messages.at(-1).content;
  assert.equal(ask[0].type, "tool_result");
  assert.match(ask.at(-1).text, /last turn.*call report_findings now/i);
  assert.deepEqual(
    last.tools.map((t: { name: string }) => t.name),
    ["report_findings"],
  );
});
