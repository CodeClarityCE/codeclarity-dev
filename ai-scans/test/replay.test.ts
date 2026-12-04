import assert from "node:assert/strict";
import { cpSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import type { CheckpointDriver } from "../src/driver.ts";
import { scriptedDriver } from "../src/drivers/scripted.ts";
import { unattendedDriver } from "../src/drivers/unattended.ts";
import { scriptedEndpoint, toolUse } from "../src/endpoints/fake.ts";
import { replayScan } from "../src/replay.ts";
import { runScan } from "../src/scan.ts";
import { LOGIN_TS, makeArchive, smokeConfig, tempDir, validFinding } from "./helpers.ts";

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
  return runScan({ configuration: smokeConfig(), archive, endpoint, driver, recordsDir: tempDir() });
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
  // Event 3 is the tool.call; its result holds the login code.
  tamper(original.recordDir, 3, "FROM Users", "FROM Userz");
  await assert.rejects(replayScan({ recordDir: original.recordDir, recordsDir: tempDir() }), /event 3 \(tool\.call\)/);
});

test("changing one byte of the last event fails replay and names that event", async () => {
  const original = await recordFakeScan();
  // The totals, which replay does not compare: only the chain can catch this.
  tamper(original.recordDir, 7, '"inputTokens":0', '"inputTokens":1');
  await assert.rejects(
    replayScan({ recordDir: original.recordDir, recordsDir: tempDir() }),
    /event 7 \(scan\.finished\)/,
  );
});

test("an edited prompt template changes the request, which fails replay", async () => {
  const original = await recordFakeScan();
  const prompts = tempDir();
  cpSync(PROMPTS_DIR, prompts, { recursive: true });
  writeFileSync(join(prompts, "probe.md"), readFileSync(join(prompts, "probe.md"), "utf8") + "\nOne more line.\n");
  await assert.rejects(
    replayScan({ recordDir: original.recordDir, recordsDir: tempDir(), promptsDir: prompts }),
    /request differs from the recorded one in event 2 \(model\.exchange, probe P1 turn 1\)/,
  );
});

test("changing one byte of scan.json fails replay and names it", async () => {
  const original = await recordFakeScan();
  const file = join(original.recordDir, "scan.json");
  writeFileSync(file, readFileSync(file, "utf8").replace('"smoke"', '"smoke" '));
  await assert.rejects(replayScan({ recordDir: original.recordDir, recordsDir: tempDir() }), /scan\.json/);
});
