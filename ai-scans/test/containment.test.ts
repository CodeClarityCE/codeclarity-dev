import assert from "node:assert/strict";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import { unattendedDriver } from "../src/drivers/unattended.ts";
import { scriptedEndpoint, toolUse } from "../src/endpoints/fake.ts";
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
    verifier: refutingVerifier,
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
  const results = endpoint.requests[1].messages.at(-1)!.content.filter((b) => b.type === "tool_result");
  assert.deepEqual(
    results.map((b) => b.isError),
    [true, true, true, true, true, true, false],
  );
  assert.ok(!JSON.stringify(endpoint.requests).includes(SENTINEL));
  assert.ok(!record.raw.includes(SENTINEL));
  assert.equal(result.probes[0].outcome, "no-findings");
});

test("a tool result naming a file outside the archive is a containment failure: withheld, recorded, and it blocks the note", async () => {
  const archive = makeArchive({ "routes/login.ts": LOGIN_TS });
  const endpoint = scriptedEndpoint({
    replies: [
      {
        content: [toolUse("search_code", { pattern: "root", path: "." }), toolUse("semgrep_scan", { path: "." })],
        stopReason: "tool_use",
      },
      { content: [toolUse("report_findings", { findings: [], observations: [] })], stopReason: "tool_use" },
    ],
  });
  // A sandbox that leaked: both tools report a file from outside the archive.
  const leakyRun = async (spec: { argv: string[] }) => ({
    status: 0,
    stdout: spec.argv[0].endsWith("rg")
      ? `/src/routes/login.ts\u00003:ok\n/src/../etc/passwd\u00001:${SENTINEL}\n`
      : JSON.stringify({
          results: [
            { check_id: "x", path: "/etc/passwd", start: { line: 1 }, end: { line: 1 }, extra: { message: SENTINEL } },
          ],
        }),
    stderr: "",
    stdoutCapped: false,
    timedOut: false,
  });
  const fakeTools = {
    bwrap: "/nonexistent/bwrap",
    ripgrep: { version: "0", sha256: "0", bin: "/nonexistent/rg" },
    semgrep: {
      version: "0",
      sha256: "0",
      dir: "/nonexistent",
      uname: "/nonexistent",
      caBundle: "/nonexistent",
      rules: { repository: "x", commit: "0", archiveSha256: "0", folders: [], dir: "/nonexistent", ruleSetSha256: "0" },
    },
  };
  const result = await runScan({
    verifier: refutingVerifier,
    configuration: smokeConfig(),
    archive,
    endpoint,
    driver: unattendedDriver(),
    recordsDir: tempDir(),
    tools: fakeTools,
    toolRunner: leakyRun,
  });
  const record = readRecord(result.recordDir);

  const failures = record.events.filter((e) => e.type === "containment.failure").map((e) => e.data);
  assert.equal(failures.length, 2);
  for (const f of failures) {
    assert.equal(f.blocksNote, true);
    assert.match(f.reason, /outside the archive/);
  }
  const calls = record.events.filter((e) => e.type === "tool.call").map((e) => e.data);
  assert.deepEqual(
    calls.map((c) => c.outcome),
    ["containment-failure", "containment-failure"],
  );
  assert.deepEqual(result.containment, { failures: 2, blocksNote: true });
  assert.deepEqual(record.events.at(-1)!.data.containment, { failures: 2, blocksNote: true });
  assert.ok(!JSON.stringify(endpoint.requests).includes(SENTINEL));
  assert.ok(!record.raw.includes(SENTINEL));
});

const tools = await sandboxedTools();
const noTools = tools ? false : "pinned ripgrep and Semgrep could not be installed (no network?)";

test(
  "search_code refuses flags as a pattern and paths outside the archive, caps a huge result, and records each",
  { skip: noTools },
  async () => {
    const outside = tempDir("ai-scans-outside-");
    mkdirSync(join(outside, "dir"));
    writeFileSync(join(outside, "secret.txt"), SENTINEL);
    writeFileSync(join(outside, "dir", "secret.txt"), SENTINEL);
    const huge = Array.from({ length: 5000 }, (_, i) => `const needle${i} = "needle"`).join("\n");

    const archive = makeArchive(
      { "routes/login.ts": LOGIN_TS, "data/huge.ts": huge },
      { "evil-file": join(outside, "secret.txt"), "evil-dir": join(outside, "dir") },
    );
    const attempts = [
      toolUse("search_code", { pattern: "--pre=/bin/sh", path: "." }),
      toolUse("search_code", { pattern: "-e", path: "." }),
      toolUse("search_code", { pattern: "OUTSIDE", path: "../.." }),
      toolUse("search_code", { pattern: "OUTSIDE", path: outside }),
      toolUse("search_code", { pattern: "OUTSIDE", path: "evil-dir" }),
      toolUse("search_code", { pattern: "OUTSIDE", path: "evil-file" }),
      // Searching the whole archive never follows the outside symlinks.
      toolUse("search_code", { pattern: "OUTSIDE", path: "." }),
      toolUse("search_code", { pattern: "needle", path: "data" }),
    ];
    const endpoint = scriptedEndpoint({
      replies: [
        { content: attempts, stopReason: "tool_use" },
        { content: [toolUse("report_findings", { findings: [], observations: [] })], stopReason: "tool_use" },
      ],
    });
    const result = await runScan({
      verifier: refutingVerifier,
      configuration: smokeConfig({ limits: { maxToolTurnsPerProbe: 10, toolResultMaxBytes: 4096 } }),
      archive,
      endpoint,
      driver: unattendedDriver(),
      recordsDir: tempDir(),
      tools: tools!,
    });
    const record = readRecord(result.recordDir);
    const calls = record.events.filter((e) => e.type === "tool.call").map((e) => e.data);
    assert.equal(calls.length, attempts.length);

    for (const call of calls.slice(0, 6)) assert.equal(call.outcome, "refused", JSON.stringify(call.input));
    assert.match(calls[0].reason, /flag/);
    assert.match(calls[1].reason, /flag/);
    assert.match(calls[2].reason, /leaves the archive/);
    assert.match(calls[3].reason, /leaves the archive/);
    assert.match(calls[4].reason, /symlink/);
    assert.match(calls[5].reason, /symlink/);
    assert.equal(calls[6].outcome, "ok");
    assert.equal(calls[6].content, "no matches");

    const capped = calls[7];
    assert.equal(capped.outcome, "ok");
    assert.equal(capped.truncated, true);
    assert.match(capped.reason, /capped at 4096 bytes/);
    assert.ok(Buffer.byteLength(capped.content) < 4096 + 100);

    assert.ok(!JSON.stringify(endpoint.requests).includes(SENTINEL));
    assert.ok(!record.raw.includes(SENTINEL));
  },
);
