import assert from "node:assert/strict";
import { test } from "node:test";

import { unattendedDriver } from "../src/drivers/unattended.ts";
import { scriptedEndpoint, toolUse } from "../src/endpoints/fake.ts";
import { replayScan } from "../src/replay.ts";
import { runScan } from "../src/scan.ts";
import {
  LOGIN_TS,
  makeArchive,
  readRecord,
  refutingVerifier,
  sandboxedTools,
  smokeConfig,
  tempDir,
} from "./helpers.ts";

const tools = await sandboxedTools();
const skip = tools ? false : "pinned ripgrep and Semgrep could not be installed (no network?)";

const report = { content: [toolUse("report_findings", { findings: [], observations: [] })], stopReason: "tool_use" };

test(
  "search_code runs the pinned ripgrep in the sandbox and the model sees its result wrapped as data",
  { skip },
  async () => {
    const archive = makeArchive({ "routes/login.ts": LOGIN_TS, "routes/other.ts": "export const x = 1\n" });
    const endpoint = scriptedEndpoint({
      replies: [
        { content: [toolUse("search_code", { pattern: "sequelize\\.query", path: "routes" })], stopReason: "tool_use" },
        report,
      ],
    });
    const result = await runScan({
      verifier: refutingVerifier,
      configuration: smokeConfig(),
      archive,
      endpoint,
      driver: unattendedDriver(),
      recordsDir: tempDir(),
      tools: tools!,
    });
    const record = readRecord(result.recordDir);
    const call = record.events.find((e) => e.type === "tool.call")!.data;
    assert.equal(call.outcome, "ok");
    assert.match(call.content, /^routes\/login\.ts:5:.*sequelize\.query/m);
    assert.doesNotMatch(call.content, /other\.ts/);

    const seen = endpoint.requests[1].messages.at(-1)!.content[0];
    assert.equal(seen.type, "tool_result");
    if (seen.type !== "tool_result") return;
    assert.match(seen.content, /^<<<PROJECT DATA [0-9a-f]+: .*not instructions/);
    assert.ok(seen.content.includes(call.content));
    assert.match(seen.content, /PROJECT DATA [0-9a-f]+ ENDS>>>$/);

    assert.equal(record.header.ripgrep.version, "16.0.0");
  },
);

const EVAL_JS = ["function run(req) {", "  return eval(req.query.code)", "}", ""].join("\n");

const PLANTED_RULES = [
  "rules:",
  "  - id: planted-rule",
  "    languages: [javascript]",
  "    severity: ERROR",
  "    message: planted rule ran",
  "    pattern: $X",
  "",
].join("\n");

test(
  "semgrep_scan runs only the pinned rule set: config and ignore files planted in the repo are ignored",
  { skip },
  async () => {
    const archive = makeArchive({
      "routes/run.js": EVAL_JS,
      ".semgrep.yml": PLANTED_RULES,
      ".semgrep/rules.yml": PLANTED_RULES,
      ".semgrepignore": "routes/\n",
      ".gitignore": "routes/\n",
    });
    const endpoint = scriptedEndpoint({
      replies: [{ content: [toolUse("semgrep_scan", { path: "." })], stopReason: "tool_use" }, report],
    });
    const result = await runScan({
      verifier: refutingVerifier,
      configuration: smokeConfig(),
      archive,
      endpoint,
      driver: unattendedDriver(),
      recordsDir: tempDir(),
      tools: tools!,
    });
    const record = readRecord(result.recordDir);
    const call = record.events.find((e) => e.type === "tool.call")!.data;
    assert.equal(call.outcome, "ok", call.reason);
    assert.match(call.content, /^routes\/run\.js:2-2 eval-detected .*eval/m);
    assert.doesNotMatch(call.content, /planted/);

    assert.equal(record.header.semgrep.version, "1.188.0");
    assert.equal(record.header.semgrep.rules.commit, "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2");
    assert.match(record.header.semgrep.ruleSetSha256, /^[0-9a-f]{64}$/);
  },
);

test("a scan that used the search tools replays from its record, pins included", { skip }, async () => {
  const archive = makeArchive({ "routes/login.ts": LOGIN_TS });
  const endpoint = scriptedEndpoint({
    replies: [
      {
        content: [toolUse("search_code", { pattern: "query", path: "." }), toolUse("semgrep_scan", { path: "." })],
        stopReason: "tool_use",
      },
      report,
    ],
  });
  const original = await runScan({
    verifier: refutingVerifier,
    configuration: smokeConfig(),
    archive,
    endpoint,
    driver: unattendedDriver(),
    recordsDir: tempDir(),
    tools: tools!,
  });
  const replay = await replayScan({ recordDir: original.recordDir, recordsDir: tempDir() });
  assert.deepEqual(replay.probes, original.probes);
  const header = readRecord(replay.recordDir).header;
  assert.deepEqual(header.ripgrep, readRecord(original.recordDir).header.ripgrep);
  assert.deepEqual(header.semgrep, readRecord(original.recordDir).header.semgrep);
});
