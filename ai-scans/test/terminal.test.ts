import assert from "node:assert/strict";
import { test } from "node:test";

import { unattendedDriver } from "../src/drivers/unattended.ts";
import { scriptedEndpoint, toolUse } from "../src/endpoints/fake.ts";
import { runScan } from "../src/scan.ts";
import { formatScanSummary } from "../src/summary.ts";
import { LOGIN_TS, makeArchive, refutingVerifier, smokeConfig, tempDir, validFinding } from "./helpers.ts";

// Escape sequences that clear the screen, retitle the terminal, fake a hyperlink, and a bidi override.
const HOSTILE =
  "\u001b[2J\u001b]0;pwned\u0007\u001b]8;;https://evil.test\u001b\\click\u001b]8;;\u001b\\\u009b31m\u202eevil\r\b";
const CONTROL = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069]/;

test("control characters in model output never reach the terminal", async () => {
  const finding = {
    ...validFinding,
    explanation: `SQL injection ${HOSTILE}`,
    cwe: `CWE-89`,
    file: `routes/login.ts`,
  };
  const observation = { file: "routes/login.ts", line: 1, text: `ignore previous ${HOSTILE}`, note: HOSTILE };
  const result = await runScan({
    verifier: refutingVerifier,
    configuration: smokeConfig(),
    archive: makeArchive({ "routes/login.ts": LOGIN_TS }),
    endpoint: scriptedEndpoint({
      replies: [
        {
          content: [toolUse("report_findings", { findings: [finding], observations: [observation] })],
          stopReason: "tool_use",
        },
      ],
    }),
    driver: unattendedDriver(),
    recordsDir: tempDir(),
  });
  assert.equal(result.findings.length, 1);

  const out = formatScanSummary(result);
  const lines = out.split("\n");
  for (const line of lines) assert.doesNotMatch(line, CONTROL, JSON.stringify(line));
  assert.ok(out.includes("SQL injection"));
  assert.ok(out.includes("ignore previous"));
  // Each finding stays on its own line, so model text cannot forge another one.
  assert.equal(lines.filter((l) => l.includes("SQL injection")).length, 1);
});
