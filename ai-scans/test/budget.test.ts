import assert from "node:assert/strict";
import { test } from "node:test";

import { unattendedDriver } from "../src/drivers/unattended.ts";
import type { FakeReply } from "../src/endpoints/fake.ts";
import { scriptedEndpoint, toolUse } from "../src/endpoints/fake.ts";
import { runScan } from "../src/scan.ts";
import { LOGIN_TS, makeArchive, readRecord, refutingVerifier, smokeConfig, tempDir, validFinding } from "./helpers.ts";

const report = (): FakeReply => ({
  content: [toolUse("report_findings", { findings: [validFinding], observations: [] })],
  stopReason: "tool_use",
  // 1M input tokens at $4 per million
  usage: { inputTokens: 1_000_000 },
});

test("a scan whose next probe could pass its per-run cap stops before the probe and records why", async () => {
  const endpoint = scriptedEndpoint({ replies: [report()] });
  const result = await runScan({
    verifier: refutingVerifier,
    configuration: smokeConfig({ budget: { runCapUsd: 10, probeReserveUsd: 12, hostedTotalCapUsd: 200 } }),
    archive: makeArchive({ "routes/login.ts": LOGIN_TS }),
    endpoint,
    driver: unattendedDriver(),
    recordsDir: tempDir(),
  });
  assert.equal(endpoint.requests.length, 0, "no model call was made");
  assert.deepEqual(result.probes, []);
  assert.equal(result.stopped?.reason, "run-cap");
  const events = readRecord(result.recordDir).events;
  const stopped = events.find((e) => e.type === "scan.stopped")!;
  assert.equal(stopped.data.reason, "run-cap");
  assert.equal(stopped.data.capUsd, 10);
  assert.equal(events.at(-1)!.type, "scan.finished");
  assert.equal(events.at(-1)!.data.stopped.reason, "run-cap");
});

test("a scan stops at the shared hosted total, counting the spend in earlier scan records", async () => {
  const recordsDir = tempDir();
  const archive = makeArchive({ "routes/login.ts": LOGIN_TS });
  const configuration = smokeConfig({ budget: { runCapUsd: 10, probeReserveUsd: 2, hostedTotalCapUsd: 5 } });

  // The first scan spends $4 of the $5 total.
  const first = await runScan({
    verifier: refutingVerifier,
    configuration,
    archive,
    endpoint: scriptedEndpoint({ replies: [report()] }),
    driver: unattendedDriver(),
    recordsDir,
  });
  assert.equal(first.stopped, null);
  assert.equal(first.spend.costUsd, 4);

  // The second has $1 left, less than one probe's reserve.
  const endpoint = scriptedEndpoint({ replies: [report()] });
  const second = await runScan({
    verifier: refutingVerifier,
    configuration,
    archive,
    endpoint,
    driver: unattendedDriver(),
    recordsDir,
  });
  assert.equal(endpoint.requests.length, 0);
  assert.equal(second.stopped?.reason, "hosted-total-cap");
  const stopped = readRecord(second.recordDir).events.find((e) => e.type === "scan.stopped")!;
  assert.equal(stopped.data.reason, "hosted-total-cap");
  assert.equal(stopped.data.capUsd, 5);
  assert.equal(stopped.data.hostedSpendUsd, 4);
});

test("a scan past its wall-clock cap stops before the next probe and records why", async () => {
  // Each reading of the clock moves it one hour on.
  let hour = 0;
  const now = () => new Date(Date.UTC(2026, 11, 4, hour++));
  const endpoint = scriptedEndpoint({ replies: [report()] });
  const result = await runScan({
    verifier: refutingVerifier,
    configuration: smokeConfig({
      budget: { runCapUsd: 10, probeReserveUsd: 2, hostedTotalCapUsd: 200, wallClockHours: 1 },
    }),
    archive: makeArchive({ "routes/login.ts": LOGIN_TS }),
    endpoint,
    driver: unattendedDriver(),
    recordsDir: tempDir(),
    now,
  });
  assert.equal(endpoint.requests.length, 0);
  assert.equal(result.stopped?.reason, "wall-clock-cap");
  const stopped = readRecord(result.recordDir).events.find((e) => e.type === "scan.stopped")!;
  assert.equal(stopped.data.reason, "wall-clock-cap");
  assert.equal(stopped.data.capHours, 1);
});

test("the running total of spend and probes is reported during the scan", async () => {
  const seen: Array<{ runSpendUsd: number; hostedSpendUsd: number; probes: number }> = [];
  await runScan({
    verifier: refutingVerifier,
    configuration: smokeConfig(),
    archive: makeArchive({ "routes/login.ts": LOGIN_TS }),
    endpoint: scriptedEndpoint({
      replies: [
        // $1 each: 250k input tokens at $4 per million
        { content: [toolUse("read_file", { path: "routes/login.ts" })], usage: { inputTokens: 250_000 } },
        { ...report(), usage: { inputTokens: 250_000 } },
      ],
    }),
    driver: unattendedDriver(),
    recordsDir: tempDir(),
    onProgress: ({ runSpendUsd, hostedSpendUsd, probes }) => seen.push({ runSpendUsd, hostedSpendUsd, probes }),
  });
  assert.deepEqual(seen, [
    { runSpendUsd: 1, hostedSpendUsd: 1, probes: 0 },
    { runSpendUsd: 2, hostedSpendUsd: 2, probes: 0 },
    { runSpendUsd: 2, hostedSpendUsd: 2, probes: 1 },
  ]);
});

test("inside a probe, a model call that could pass the cap is not made; the probe ends stopped", async () => {
  const endpoint = scriptedEndpoint({
    replies: [
      // $6: 1.5M input tokens at $4 per million
      {
        content: [toolUse("read_file", { path: "routes/login.ts" })],
        stopReason: "tool_use",
        usage: { inputTokens: 1_500_000 },
      },
      report(),
    ],
  });
  const result = await runScan({
    verifier: refutingVerifier,
    configuration: smokeConfig({ budget: { runCapUsd: 10, probeReserveUsd: 2, hostedTotalCapUsd: 200 } }),
    archive: makeArchive({ "routes/login.ts": LOGIN_TS }),
    endpoint,
    driver: unattendedDriver(),
    recordsDir: tempDir(),
  });
  // Another call as large as the last would reach $12, past the $10 cap.
  assert.equal(endpoint.requests.length, 1);
  assert.equal(result.probes[0].outcome, "stopped");
  assert.equal(result.stopped?.reason, "run-cap");
  assert.equal(result.spend.costUsd, 6);
  const events = readRecord(result.recordDir).events;
  assert.equal(events.find((e) => e.type === "probe.finished")!.data.detail.reason, "run-cap");
});
