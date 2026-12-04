import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { test } from "node:test";

import { unattendedDriver } from "../src/drivers/unattended.ts";
import { scriptedEndpoint, toolUse } from "../src/endpoints/fake.ts";
import { lineage } from "../src/lineage.ts";
import { runScan } from "../src/scan.ts";
import { LOGIN_TS, makeArchive, refutingVerifier, smokeConfig, tempDir, validFinding } from "./helpers.ts";

const CLI = join(import.meta.dirname, "..", "src", "cli.ts");

async function recordFakeScan() {
  const archive = makeArchive({ "routes/login.ts": LOGIN_TS });
  const endpoint = scriptedEndpoint({
    replies: [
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
    driver: unattendedDriver(),
    recordsDir: tempDir(),
  });
}

test("lineage walks a smoke finding back through its verdict, citation check, probe, hypothesis and given slice to the first event", async () => {
  const { recordDir } = await recordFakeScan();
  const steps = lineage(recordDir, "P1-F1");
  assert.deepEqual(
    steps.map((s) => [s.kind, s.seq]),
    [
      ["finding", 12],
      ["verdict", 7],
      ["citation", 10],
      ["probe", 6],
      ["probe", 4],
      ["hypothesis", 2],
      ["slice", 1],
      ["scan", 0],
    ],
  );
  assert.match(steps[0].summary, /CWE-89/);
  assert.match(steps[5].summary, /H1 injection \(given\)/);
  assert.match(steps[6].summary, /S1 Login route/);
});

test("lineage of an unknown finding fails", async () => {
  const { recordDir } = await recordFakeScan();
  assert.throws(() => lineage(recordDir, "P9-F9"), /no finding P9-F9/);
});

test("the lineage and replay commands print the chain and the replayed findings", async () => {
  const { recordDir } = await recordFakeScan();
  const shown = spawnSync(process.execPath, [CLI, "lineage", "--record", recordDir, "--finding", "P1-F1"], {
    encoding: "utf8",
  });
  assert.equal(shown.status, 0, shown.stderr);
  assert.match(shown.stdout, /P1-F1/);
  assert.match(shown.stdout, /scan\.started/);

  const replayed = spawnSync(process.execPath, [CLI, "replay", "--record", recordDir, "--records-dir", tempDir()], {
    encoding: "utf8",
  });
  assert.equal(replayed.status, 0, replayed.stderr);
  assert.match(replayed.stdout, /replay matches/);
  assert.match(replayed.stdout, /P1-F1/);

  const verified = spawnSync(process.execPath, [CLI, "verify", "--record", recordDir], { encoding: "utf8" });
  assert.equal(verified.status, 0, verified.stderr);
  assert.match(verified.stdout, /hash chain intact: scan\.json and 13 events/);
});
