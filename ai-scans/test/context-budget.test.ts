import assert from "node:assert/strict";
import { test } from "node:test";

import { unattendedDriver } from "../src/drivers/unattended.ts";
import type { ModelRequest } from "../src/endpoint.ts";
import type { FakeReply } from "../src/endpoints/fake.ts";
import { scriptedEndpoint, toolUse } from "../src/endpoints/fake.ts";
import { validateConfiguration } from "../src/config.ts";
import { replayScan } from "../src/replay.ts";
import { runScan } from "../src/scan.ts";
import { LOGIN_TS, makeArchive, readRecord, refutingVerifier, smokeConfig, tempDir } from "./helpers.ts";

const readLogin = (usage: FakeReply["usage"]): FakeReply => ({
  content: [toolUse("read_file", { path: "routes/login.ts" })],
  stopReason: "tool_use",
  usage,
});
const reportNothing: FakeReply = {
  content: [toolUse("report_findings", { findings: [], observations: [] })],
  stopReason: "tool_use",
  usage: { inputTokens: 1200 },
};

// The text the harness added at the end of the request's last message.
const lastNote = (request: ModelRequest) => {
  const block = request.messages.at(-1)!.content.at(-1)!;
  return block.type === "text" ? block.text : "";
};

const limits = { maxToolTurnsPerProbe: 10, toolResultMaxBytes: 65536, reportAtContextTokens: 1000 };

async function smokeWith(replies: FakeReply[]) {
  const endpoint = scriptedEndpoint({ replies });
  const result = await runScan({
    verifier: refutingVerifier,
    configuration: smokeConfig({ limits }),
    archive: makeArchive({ "routes/login.ts": LOGIN_TS }),
    endpoint,
    driver: unattendedDriver(),
    recordsDir: tempDir(),
  });
  return { result, endpoint, record: readRecord(result.recordDir) };
}

// Ollama reports only input tokens; Anthropic splits them into uncached, cache read and cache write.
const underBudget = readLogin({ inputTokens: 400 });
const atBudget = readLogin({ inputTokens: 600, cacheReadTokens: 300, cacheWriteTokens: 100 });

test("once a turn's input tokens reach the context budget, the next turn is the last", async () => {
  const { result, endpoint } = await smokeWith([underBudget, atBudget, reportNothing]);
  assert.equal(result.probes[0].outcome, "no-findings");
  const [first, second, last] = endpoint.requests;
  assert.match(lastNote(first), /10 tool turns left/);
  assert.match(lastNote(second), /9 tool turns left/);
  assert.deepEqual(
    last.tools.map((t) => t.name),
    ["report_findings"],
  );
  assert.match(lastNote(last), /last turn.*call report_findings now/i);
});

test("the record says why the probe's last turn came early", async () => {
  const { result, record } = await smokeWith([underBudget, atBudget, reportNothing]);
  const early = record.events.filter((e) => e.type === "probe.last-turn");
  assert.deepEqual(
    early.map((e) => e.data),
    [
      {
        probeId: result.probes[0].probeId,
        turn: 3,
        reason: "context-budget",
        contextTokens: 1000,
        reportAtContextTokens: 1000,
        turnsLeftByLimit: 8,
      },
    ],
  );
});

test("a probe that calls another tool on its early last turn ends as turn-limit", async () => {
  const { result, endpoint } = await smokeWith([underBudget, atBudget, readLogin({ inputTokens: 1300 })]);
  assert.equal(result.probes[0].outcome, "turn-limit");
  assert.equal(endpoint.requests.length, 3);
});

test("a malformed report on the early last turn is retried as the last turn again", async () => {
  const badReport: FakeReply = {
    content: [toolUse("report_findings", { findings: "none" })],
    stopReason: "tool_use",
    usage: { inputTokens: 1200 },
  };
  const { result, endpoint } = await smokeWith([underBudget, atBudget, badReport, reportNothing]);
  assert.equal(result.probes[0].outcome, "no-findings");
  assert.deepEqual(
    endpoint.requests[3].tools.map((t) => t.name),
    ["report_findings"],
  );
});

test("a probe whose last turn came early replays to the same decision", async () => {
  const { result } = await smokeWith([underBudget, atBudget, reportNothing]);
  const replay = await replayScan({ recordDir: result.recordDir, recordsDir: tempDir() });
  assert.deepEqual(replay.probes, result.probes);
  const replayed = readRecord(replay.recordDir).events.filter((e) => e.type === "probe.last-turn");
  assert.deepEqual(
    replayed.map((e) => e.data.turn),
    [3],
  );
});

test("a context budget that is not a positive number is refused", () => {
  assert.throws(
    () => validateConfiguration(smokeConfig({ limits: { ...limits, reportAtContextTokens: 0 } })),
    /limits must be positive/,
  );
});
