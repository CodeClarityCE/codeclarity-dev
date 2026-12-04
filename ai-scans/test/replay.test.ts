import assert from "node:assert/strict";
import { cpSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import { earlierHostedSpend } from "../src/budget.ts";
import type { CheckpointDriver } from "../src/driver.ts";
import { scriptedDriver } from "../src/drivers/scripted.ts";
import { unattendedDriver } from "../src/drivers/unattended.ts";
import { scriptedEndpoint, toolUse } from "../src/endpoints/fake.ts";
import { replayScan } from "../src/replay.ts";
import { runScan } from "../src/scan.ts";
import { LOGIN_TS, makeArchive, refutingVerifier, smokeConfig, tempDir, validFinding } from "./helpers.ts";

const PROMPTS_DIR = join(import.meta.dirname, "..", "prompts");

// Records a fake smoke scan: one read_file call, then one finding.
async function recordFakeScan(driver: CheckpointDriver = unattendedDriver()) {
  const archive = makeArchive({ "routes/login.ts": LOGIN_TS, "package.json": "{}" });
  const endpoint = scriptedEndpoint({
    replies: [
      { content: [toolUse("read_file", { path: "routes/login.ts" })], stopReason: "tool_use" },
      {
        content: [toolUse("report_findings", { findings: [validFinding], observations: [] })],
        stopReason: "tool_use",
      },
    ],
  });
  return runScan({
    verifier: refutingVerifier,
    configuration: smokeConfig(),
    archive,
    endpoint,
    driver,
    recordsDir: tempDir(),
  });
}

test("replaying a recorded fake scan reaches identical findings", async () => {
  const original = await recordFakeScan();
  const replay = await replayScan({ recordDir: original.recordDir, recordsDir: tempDir() });
  assert.equal(replay.findings.length, 1);
  assert.deepEqual(replay.findings, original.findings);
  assert.deepEqual(replay.probes, original.probes);
});

test("replay gives back the recorded checkpoint decisions, not its own", async () => {
  const original = await recordFakeScan(scriptedDriver([() => ({ kind: "findings", rejected: ["P1-F1"] })]));
  assert.equal(original.findings.length, 0);
  const replay = await replayScan({ recordDir: original.recordDir, recordsDir: tempDir() });
  assert.deepEqual(replay.findings, []);
});

test("replay reproduces a recorded cap stop inside a probe", async () => {
  const endpoint = scriptedEndpoint({
    replies: [
      // $6: 1.5M input tokens at $4 per million; another call that size would pass the $10 cap.
      {
        content: [toolUse("read_file", { path: "routes/login.ts" })],
        stopReason: "tool_use",
        usage: { inputTokens: 1_500_000 },
      },
    ],
  });
  const original = await runScan({
    verifier: refutingVerifier,
    configuration: smokeConfig({ budget: { runCapUsd: 10, probeReserveUsd: 2, hostedTotalCapUsd: 200 } }),
    archive: makeArchive({ "routes/login.ts": LOGIN_TS }),
    endpoint,
    driver: unattendedDriver(),
    recordsDir: tempDir(),
  });
  assert.equal(original.stopped?.reason, "run-cap");
  const replay = await replayScan({ recordDir: original.recordDir, recordsDir: tempDir() });
  assert.deepEqual(replay.probes, [{ probeId: "P1", outcome: "stopped" }]);
  assert.equal(replay.stopped?.reason, "run-cap");
});

test("replay follows the record, not today's hosted total, and its own record adds no spend", async () => {
  const recordsDir = tempDir();
  // The original spends $4 of a $5 hosted total, so a fresh scan here would now stop.
  const original = await runScan({
    verifier: refutingVerifier,
    configuration: smokeConfig({ budget: { runCapUsd: 10, probeReserveUsd: 2, hostedTotalCapUsd: 5 } }),
    archive: makeArchive({ "routes/login.ts": LOGIN_TS }),
    endpoint: scriptedEndpoint({
      replies: [
        {
          content: [toolUse("report_findings", { findings: [validFinding], observations: [] })],
          stopReason: "tool_use",
          usage: { inputTokens: 1_000_000 },
        },
      ],
    }),
    driver: unattendedDriver(),
    recordsDir,
  });
  assert.equal(original.stopped, null);
  const replay = await replayScan({ recordDir: original.recordDir, recordsDir });
  assert.deepEqual(replay.findings, original.findings);
  assert.equal(earlierHostedSpend(recordsDir), 4);
});

// Changes one character inside one event line, keeping the line valid JSON.
function tamper(recordDir: string, seq: number, from: string, to: string) {
  const file = join(recordDir, "events.jsonl");
  const lines = readFileSync(file, "utf8").split("\n");
  assert.ok(lines[seq].includes(from), `event ${seq} has no ${from}`);
  lines[seq] = lines[seq].replace(from, to);
  writeFileSync(file, lines.join("\n"));
}

test("changing one byte of a middle event fails replay and names that event", async () => {
  const original = await recordFakeScan();
  // Event 6 is the tool.call; its result holds the login code.
  tamper(original.recordDir, 6, "FROM Users", "FROM Userz");
  await assert.rejects(replayScan({ recordDir: original.recordDir, recordsDir: tempDir() }), /event 6 \(tool\.call\)/);
});

test("changing one byte of the last event fails replay and names that event", async () => {
  const original = await recordFakeScan();
  // The totals, which replay does not compare: only the chain can catch this.
  tamper(original.recordDir, 14, '"inputTokens":0', '"inputTokens":1');
  await assert.rejects(
    replayScan({ recordDir: original.recordDir, recordsDir: tempDir() }),
    /event 14 \(scan\.finished\)/,
  );
});

test("an edited prompt template changes the request, which fails replay", async () => {
  const original = await recordFakeScan();
  const prompts = tempDir();
  cpSync(PROMPTS_DIR, prompts, { recursive: true });
  writeFileSync(join(prompts, "probe.md"), readFileSync(join(prompts, "probe.md"), "utf8") + "\nOne more line.\n");
  await assert.rejects(
    replayScan({ recordDir: original.recordDir, recordsDir: tempDir(), promptsDir: prompts }),
    /request differs from the recorded one in event 5 \(model\.exchange, probe P1 turn 1\)/,
  );
});

test("changing one byte of scan.json fails replay and names it", async () => {
  const original = await recordFakeScan();
  const file = join(original.recordDir, "scan.json");
  writeFileSync(file, readFileSync(file, "utf8").replace('"smoke"', '"smoke" '));
  await assert.rejects(replayScan({ recordDir: original.recordDir, recordsDir: tempDir() }), /scan\.json/);
});
