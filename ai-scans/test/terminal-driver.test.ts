import assert from "node:assert/strict";
import { PassThrough } from "node:stream";
import { test } from "node:test";

import { terminalDriver } from "../src/drivers/terminal.ts";
import { replayScan } from "../src/replay.ts";
import { refutingVerifier, tempDir, unattendedConfig, validFinding } from "./helpers.ts";
import { findings, h, hypotheses, LOGIN, scan, SEARCH } from "./staged.ts";

// Clears the screen, retitles the terminal and reverses text, if printed raw.
const HOSTILE = "\u001b[2J\u001b]0;pwned\u0007\u202eevil";
const CONTROL = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069]/;

test("the terminal driver turns typed commands into checkpoint decisions and prints model text plain", async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  let printed = "";
  output.on("data", (chunk) => (printed += chunk));
  input.end(
    [
      // recon: S9 does not exist, so that command is not applied
      "drop S9",
      "drop S2",
      "guide slice S1 raw queries live in models/",
      "",
      // triage
      "add S1 ssrf the avatar URL is fetched",
      "reject H1",
      "done",
      // iteration, H2 (the user's) first: replace it, then run the replacement
      "redirect S1 xss the search term is echoed",
      "",
      // findings
      "accept P2-F1",
      "",
    ].join("\n") + "\n",
  );
  const config = unattendedConfig({ mode: "companion", slices: [LOGIN, SEARCH] });
  const driver = terminalDriver({ input, output, author: "tester", attackFocusCatalog: config.attackFocusCatalog });

  const { result, ofType } = await scan(
    {
      triage: () => hypotheses([{ ...h("injection", 0.9), reason: `email reaches SQL ${HOSTILE}` }]),
      iteration: () => findings([{ ...validFinding, explanation: `raw query ${HOSTILE}` }]),
    },
    {
      configuration: { ...config, iteration: { ...config.iteration, passMax: 1 } },
      driver,
      verifier: refutingVerifier,
    },
  );

  for (const line of printed.split("\n")) assert.doesNotMatch(line, CONTROL);
  assert.match(printed, /email reaches SQL \[2J\]0;pwnedevil/);
  assert.match(printed, /not applied: unknown slice S9/);
  assert.deepEqual(
    ofType("checkpoint").map((c) => c.decision),
    [
      {
        kind: "recon",
        remove: ["S2"],
        change: [],
        add: [],
        guidance: [guidanceBy("slice", "S1", "raw queries live in models/")],
      },
      {
        kind: "triage",
        accept: [],
        reject: ["H1"],
        add: [{ sliceId: "S1", attackFocus: "ssrf", reason: "the avatar URL is fetched" }],
        guidance: [],
      },
      {
        kind: "iteration",
        action: "redirect",
        redirect: { sliceId: "S1", attackFocus: "xss", reason: "the search term is echoed" },
        guidance: [],
      },
      { kind: "iteration", action: "continue", guidance: [] },
      { kind: "findings", rejected: [], accepted: ["P2-F1"], guidance: [] },
    ],
  );
  assert.deepEqual(
    result.findings.map((f) => [f.id, f.review]),
    [["P2-F1", "user-accepted"]],
  );
  const replay = await replayScan({ recordDir: result.recordDir, recordsDir: tempDir() });
  assert.deepEqual(replay.findings, result.findings);
});

const guidanceBy = (kind: string, id: string, text: string) => ({ target: { kind, id }, text, author: "tester" });

test("the terminal driver stops the scan when its input ends mid-checkpoint", async () => {
  const input = new PassThrough();
  input.end("drop S2\n");
  const config = unattendedConfig({ mode: "companion", slices: [LOGIN, SEARCH] });
  const driver = terminalDriver({
    input,
    output: new PassThrough(),
    author: "tester",
    attackFocusCatalog: config.attackFocusCatalog,
  });
  await assert.rejects(
    scan({ triage: () => hypotheses([]) }, { configuration: config, driver, verifier: refutingVerifier }),
    /the terminal closed at the recon checkpoint/,
  );
});

test("on a real terminal, lines typed before a checkpoint asks are dropped", async () => {
  const input = Object.assign(new PassThrough(), { isTTY: true });
  const driver = terminalDriver({
    input,
    output: new PassThrough(),
    author: "tester",
    attackFocusCatalog: unattendedConfig().attackFocusCatalog,
  });
  input.write("drop S2\n");
  await new Promise((resolve) => setImmediate(resolve));
  const decision = driver.checkpoint({ kind: "recon", slices: [LOGIN, SEARCH] });
  input.write("drop S1\n\n");
  assert.deepEqual(await decision, { kind: "recon", remove: ["S1"], change: [], add: [], guidance: [] });
  driver.close();
});
