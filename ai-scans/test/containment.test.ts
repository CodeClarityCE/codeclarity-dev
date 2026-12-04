import assert from "node:assert/strict";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import { unattendedDriver } from "../src/drivers/unattended.ts";
import { scriptedEndpoint, toolUse } from "../src/endpoints/fake.ts";
import { runScan } from "../src/scan.ts";
import { LOGIN_TS, makeArchive, readRecord, smokeConfig, tempDir } from "./helpers.ts";

const SENTINEL = "OUTSIDE-THE-ARCHIVE-SENTINEL-7f3a";

test("paths outside the archive, and symlinks pointing outside it, are refused and recorded", async () => {
  const outside = tempDir("ai-scans-outside-");
  mkdirSync(join(outside, "dir"));
  writeFileSync(join(outside, "secret.txt"), SENTINEL);
  writeFileSync(join(outside, "dir", "secret.txt"), SENTINEL);

  const archive = makeArchive(
    { "routes/login.ts": LOGIN_TS },
    {
      "evil-file": join(outside, "secret.txt"),
      "evil-dir": join(outside, "dir"),
      "routes/alias.ts": "login.ts",
    },
  );

  const attempts = [
    toolUse("read_file", { path: "../../secret.txt" }),
    toolUse("read_file", { path: join(outside, "secret.txt") }),
    toolUse("read_file", { path: "evil-file" }),
    toolUse("read_file", { path: "evil-dir/secret.txt" }),
    toolUse("list_directory", { path: "evil-dir" }),
    toolUse("list_directory", { path: ".." }),
    // A symlink that stays inside the archive is fine.
    toolUse("read_file", { path: "routes/alias.ts" }),
  ];
  const endpoint = scriptedEndpoint({
    replies: [
      { content: attempts, stopReason: "tool_use" },
      { content: [toolUse("report_findings", { findings: [], observations: [] })], stopReason: "tool_use" },
    ],
  });

  const result = await runScan({
    configuration: smokeConfig(),
    archive,
    endpoint,
    driver: unattendedDriver(),
    recordsDir: tempDir(),
  });
  const record = readRecord(result.recordDir);

  const calls = record.events.filter((e) => e.type === "tool.call").map((e) => e.data);
  assert.equal(calls.length, attempts.length);
  const refused = calls.slice(0, 6);
  for (const call of refused) {
    assert.equal(call.outcome, "refused", `expected ${JSON.stringify(call.input)} to be refused`);
    assert.ok(call.reason.length > 0);
  }
  assert.match(refused[0].reason, /leaves the archive/);
  assert.match(refused[1].reason, /leaves the archive/);
  assert.match(refused[2].reason, /symlink/);
  assert.match(refused[3].reason, /symlink/);
  assert.match(refused[4].reason, /symlink/);
  assert.match(refused[5].reason, /leaves the archive/);
  assert.equal(calls[6].outcome, "ok");

  // The model saw each refusal as an error result, and nothing outside was ever read.
  const results = endpoint.requests[1].messages.at(-1)!.content;
  assert.deepEqual(
    results.map((b) => b.type === "tool_result" && b.isError),
    [true, true, true, true, true, true, false],
  );
  assert.ok(!JSON.stringify(endpoint.requests).includes(SENTINEL));
  assert.ok(!record.raw.includes(SENTINEL));
  assert.equal(result.probes[0].outcome, "no-findings");
});
