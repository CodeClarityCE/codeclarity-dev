import assert from "node:assert/strict";
import { test } from "node:test";

import { unattendedDriver } from "../src/drivers/unattended.ts";
import type { ModelRequest } from "../src/endpoint.ts";
import type { FakeReply } from "../src/endpoints/fake.ts";
import { scriptedEndpoint, toolUse } from "../src/endpoints/fake.ts";
import { replayScan } from "../src/replay.ts";
import { runScan } from "../src/scan.ts";
import { validateConfiguration } from "../src/config.ts";
import {
  LOGIN_TS,
  makeArchive,
  readRecord,
  refutingVerifier,
  smokeConfig,
  tempDir,
  unattendedConfig,
} from "./helpers.ts";
import { hypotheses, scan, slice, slices } from "./staged.ts";

const readLogin: FakeReply = {
  content: [toolUse("read_file", { path: "routes/login.ts" })],
  stopReason: "tool_use",
};
const reportNothing: FakeReply = {
  content: [toolUse("report_findings", { findings: [], observations: [] })],
  stopReason: "tool_use",
};

// The text the harness added at the end of the request's last message.
const lastNote = (request: ModelRequest) => {
  const block = request.messages.at(-1)!.content.at(-1)!;
  return block.type === "text" ? block.text : "";
};

async function smokeWith(replies: FakeReply[], maxToolTurnsPerProbe = 3) {
  const endpoint = scriptedEndpoint({ replies });
  const result = await runScan({
    verifier: refutingVerifier,
    configuration: smokeConfig({ limits: { maxToolTurnsPerProbe, toolResultMaxBytes: 65536 } }),
    archive: makeArchive({ "routes/login.ts": LOGIN_TS }),
    endpoint,
    driver: unattendedDriver(),
    recordsDir: tempDir(),
  });
  return { result, endpoint, record: readRecord(result.recordDir) };
}

test("each turn tells the model how many tool turns it has left, and the last offers only the report tool", async () => {
  const { result, endpoint } = await smokeWith([readLogin, readLogin, reportNothing]);
  assert.equal(result.probes[0].outcome, "no-findings");
  const [first, second, last] = endpoint.requests;
  assert.match(lastNote(first), /3 tool turns left/);
  assert.match(lastNote(second), /2 tool turns left/);
  assert.ok(first.tools.length > 1);
  assert.deepEqual(
    last.tools.map((t) => t.name),
    ["report_findings"],
  );
  assert.match(lastNote(last), /last turn.*call report_findings now/i);
});

test("a probe that still does not report on its last turn ends as turn-limit", async () => {
  const { result } = await smokeWith([readLogin, readLogin, readLogin]);
  assert.equal(result.probes[0].outcome, "turn-limit");
});

test("a probe that reported on its last turn replays the same requests", async () => {
  const { result } = await smokeWith([readLogin, readLogin, reportNothing]);
  const replay = await replayScan({ recordDir: result.recordDir, recordsDir: tempDir() });
  assert.deepEqual(replay.probes, result.probes);
});

test("recon has its own turn limit; other probe kinds keep the shared one", async () => {
  let reconTurn = 0;
  const { endpoint } = await scan(
    {
      recon: () => (++reconTurn === 1 ? readLogin : slices([slice("Login", 1)])),
      triage: () => hypotheses([]),
    },
    {
      configuration: unattendedConfig({
        limits: { maxToolTurnsPerProbe: 5, maxToolTurnsPerRecon: 2, toolResultMaxBytes: 65536 },
      }),
    },
  );
  const recon = endpoint.requests.filter((r) => r.tools.some((t) => t.name === "report_slices"));
  assert.equal(recon.length, 2);
  assert.match(lastNote(recon[0]), /2 tool turns left/);
  assert.deepEqual(
    recon[1].tools.map((t) => t.name),
    ["report_slices"],
  );
  const triage = endpoint.requests.find((r) => r.tools.some((t) => t.name === "report_hypotheses"))!;
  assert.match(lastNote(triage), /5 tool turns left/);
});

test("a recon turn limit that is not a positive number is refused", () => {
  assert.throws(
    () =>
      validateConfiguration(
        unattendedConfig({ limits: { maxToolTurnsPerProbe: 5, maxToolTurnsPerRecon: 0, toolResultMaxBytes: 65536 } }),
      ),
    /limits must be positive/,
  );
});
