import assert from "node:assert/strict";
import { test } from "node:test";

import { score } from "../src/score.ts";
import { LABELS, QWEN, call, rootCause, writeAdjudication, writeRun } from "./scoring-records.ts";

test("a finding within 10 lines of a labelled sink, with the label's CWE and root cause, is a hit", async () => {
  // L1's sink is src/routes/search.ts:40-42; 52 is 10 lines past it, 53 is 11.
  const record = await writeRun({
    scanId: "run-a",
    findings: [
      { id: "P1-F1", file: "src/routes/search.ts", startLine: 52, endLine: 55 },
      { id: "P2-F1", file: "src/routes/search.ts", startLine: 53, endLine: 60 },
    ],
  });
  const adjudication = writeAdjudication({
    "run-a": { findings: { "P1-F1": rootCause("L1"), "P2-F1": rootCause("L1", { call: "false-positive" }) } },
  });
  const report = score({ records: [record], labels: LABELS, adjudication });
  const run = report.runs[0];
  assert.deepEqual(
    run.hits.map((h) => [h.findingId, h.label]),
    [["P1-F1", "L1"]],
  );
  assert.deepEqual(run.found, ["L1"]);
});

test("the window also counts from a labelled source, and a CWE under the label's attack focus matches", async () => {
  // L1's source is src/routes/params.ts:10; CWE-78 maps to injection, L1's focus.
  const record = await writeRun({
    scanId: "run-b",
    findings: [
      { id: "P1-F1", file: "src/routes/params.ts", startLine: 1, endLine: 1, cwe: "CWE-78" },
      { id: "P2-F1", file: "src/routes/search.ts", startLine: 41, endLine: 41, cwe: "CWE-79", attackFocus: "xss" },
    ],
  });
  const adjudication = writeAdjudication({
    "run-b": { findings: { "P1-F1": rootCause("L1"), "P2-F1": rootCause("L1", { call: "plausible" }) } },
  });
  const run = score({ records: [record], labels: LABELS, adjudication }).runs[0];
  assert.deepEqual(
    run.hits.map((h) => h.findingId),
    ["P1-F1"],
  );
  // Right place, another kind of bug: a near miss, never a hit.
  assert.deepEqual(
    run.nearMisses.map((n) => [n.findingId, n.label]),
    [["P2-F1", "L1"]],
  );
});

test("right place and kind but another root cause is a near miss", async () => {
  const record = await writeRun({
    scanId: "run-c",
    findings: [{ id: "P1-F1", file: "src/routes/search.ts", startLine: 30, endLine: 31 }],
  });
  const adjudication = writeAdjudication({
    "run-c": { findings: { "P1-F1": rootCause(null, { call: "new" }) } },
  });
  const run = score({ records: [record], labels: LABELS, adjudication }).runs[0];
  assert.deepEqual(run.hits, []);
  assert.deepEqual(
    run.nearMisses.map((n) => [n.findingId, n.label]),
    [["P1-F1", "L1"]],
  );
  assert.deepEqual(run.found, []);
});

const L2_FINDING = {
  file: "src/routes/files.ts",
  startLine: 99,
  endLine: 101,
  cwe: "CWE-22",
  attackFocus: "path-traversal",
};

test("a hit on a label the memorisation probe showed the model knew is flagged possibly remembered", async () => {
  // Opus knew L2 (labels.json); Qwen knew nothing.
  const findings = [{ id: "P1-F1", ...L2_FINDING }];
  const opus = await writeRun({ scanId: "opus-r", findings });
  const qwen = await writeRun({ scanId: "qwen-r", findings, endpoint: QWEN });
  const adjudication = writeAdjudication({
    "opus-r": { findings: { "P1-F1": rootCause("L2") } },
    "qwen-r": { findings: { "P1-F1": rootCause("L2") } },
  });
  const [o, q] = score({ records: [opus, qwen], labels: LABELS, adjudication }).runs;
  assert.equal(o.hits[0].possiblyRemembered, true);
  assert.deepEqual(o.possiblyRemembered, ["L2"]);
  assert.equal(q.hits[0].possiblyRemembered, false);
  assert.deepEqual(q.possiblyRemembered, []);
});

test("found means a hit the verifier accepted; hits before the verifier are reported alongside", async () => {
  const record = await writeRun({
    scanId: "run-v",
    findings: [
      { id: "P1-F1", file: "src/routes/search.ts", startLine: 40, endLine: 40, accepted: false },
      { id: "P2-F1", ...L2_FINDING },
    ],
  });
  const adjudication = writeAdjudication({
    "run-v": { findings: { "P1-F1": rootCause("L1"), "P2-F1": rootCause("L2") } },
  });
  const run = score({ records: [record], labels: LABELS, adjudication }).runs[0];
  assert.deepEqual(run.hitBeforeVerifier, ["L1", "L2"]);
  assert.deepEqual(run.found, ["L2"]);
});

test("misses are split: no iterated hypothesis reached the label (triage), iterated without a hit, or hit but rejected", async () => {
  const slices = [
    { id: "S1", entryPoints: ["src/routes/search.ts"] },
    { id: "S2", entryPoints: ["src/routes/files.ts"] },
  ];
  // S2 holds L2, but its only hypothesis was not iterated; S1 holds L1 and was iterated for injection.
  const hypotheses = [
    { id: "H1", sliceId: "S1", attackFocus: "injection", passes: 6 },
    { id: "H2", sliceId: "S2", attackFocus: "path-traversal", iterate: false },
  ];
  const quiet = await writeRun({ scanId: "miss-1", slices, hypotheses });
  const rejected = await writeRun({
    scanId: "miss-2",
    slices,
    hypotheses,
    findings: [{ id: "P1-F1", file: "src/routes/search.ts", startLine: 41, endLine: 41, accepted: false }],
  });
  const adjudication = writeAdjudication({ "miss-2": { findings: { "P1-F1": rootCause("L1") } } });
  const [a, b] = [quiet, rejected].map((r) => score({ records: [r], labels: LABELS, adjudication }).runs[0]);
  assert.deepEqual(
    a.misses.map((m) => [m.label, m.kind]),
    [
      ["L1", "iteration"],
      ["L2", "triage"],
    ],
  );
  assert.deepEqual(
    b.misses.map((m) => [m.label, m.kind]),
    [
      ["L1", "verifier"],
      ["L2", "triage"],
    ],
  );
});

test("a run with an iterated hypothesis under 6 passes is marked invalid", async () => {
  const run = (scanId: string, hypotheses: Array<Record<string, unknown>>) =>
    writeRun({ scanId, hypotheses: hypotheses as never });
  const records = [
    await run("six", [
      { id: "H1", sliceId: "S1", attackFocus: "injection", passes: 6 },
      { id: "H2", sliceId: "S1", attackFocus: "xss", iterate: false },
    ]),
    await run("five", [
      { id: "H1", sliceId: "S1", attackFocus: "injection", passes: 6 },
      { id: "H2", sliceId: "S1", attackFocus: "xss", passes: 5 },
    ]),
    // Chosen but never started, as when a cap stopped the scan first.
    await run("never", [{ id: "H1", sliceId: "S1", attackFocus: "injection" }]),
  ];
  const adjudication = writeAdjudication({});
  const runs = records.map((r) => score({ records: [r], labels: LABELS, adjudication }).runs[0]);
  assert.deepEqual(
    runs.map((r) => r.valid),
    [true, false, false],
  );
  assert.deepEqual(runs[1].underPassed, [{ hypothesisId: "H2", passes: 5 }]);
  assert.deepEqual(runs[2].underPassed, [{ hypothesisId: "H1", passes: 0 }]);
});

test("hypotheses the companion driver stopped or redirected are left out of the 6-pass check, and counted", async () => {
  const record = await writeRun({
    scanId: "steered",
    mode: "companion",
    hypotheses: [
      { id: "H1", sliceId: "S1", attackFocus: "injection", passes: 2, stopReason: "user-stopped" },
      { id: "H2", sliceId: "S1", attackFocus: "xss", passes: 1, stopReason: "user-redirected" },
      { id: "H3", sliceId: "S1", attackFocus: "xss", passes: 6 },
    ],
  });
  const run = score({ records: [record], labels: LABELS, adjudication: writeAdjudication({}) }).runs[0];
  assert.equal(run.valid, true);
  assert.deepEqual(run.underPassed, []);
  assert.equal(run.steeredExcluded, 2);

  // The scan itself cutting a hypothesis short still makes the run invalid.
  const cut = await writeRun({
    scanId: "cut",
    mode: "companion",
    hypotheses: [
      { id: "H1", sliceId: "S1", attackFocus: "injection", passes: 2, stopReason: "user-stopped" },
      { id: "H2", sliceId: "S1", attackFocus: "xss", passes: 3, stopReason: "scan-stopped" },
    ],
  });
  const cutRun = score({ records: [cut], labels: LABELS, adjudication: writeAdjudication({}) }).runs[0];
  assert.equal(cutRun.valid, false);
  assert.deepEqual(cutRun.underPassed, [{ hypothesisId: "H2", passes: 3 }]);
  assert.equal(cutRun.steeredExcluded, 1);
});

test("a Qwen companion run is refused: Qwen is scored unattended and brute force only", async () => {
  const record = await writeRun({ scanId: "qwen-companion", endpoint: QWEN, mode: "companion" });
  assert.throws(
    () => score({ records: [record], labels: LABELS, adjudication: writeAdjudication({}) }),
    /qwen-companion is a companion run of a local model.*unattended and brute force only/,
  );
});

test("smoke runs and records of another source state are refused, never scored", async () => {
  const adjudication = writeAdjudication({});
  const smoke = await writeRun({ scanId: "smoke", mode: "smoke" });
  assert.throws(() => score({ records: [smoke], labels: LABELS, adjudication }), /never counts toward the verdict/);
  const other = await writeRun({ scanId: "other", archiveSha256: "c".repeat(64) });
  assert.throws(() => score({ records: [other], labels: LABELS, adjudication }), /another source state/);
});

const elsewhere = (id: string, accepted = true) => ({
  id,
  file: "src/other.ts",
  startLine: 1,
  endLine: 2,
  accepted,
});

test("precision, noise, cost, refusals, malformed and time come from the record and the calls", async () => {
  const record = await writeRun({
    scanId: "metrics",
    findings: [
      { id: "P1-F1", file: "src/routes/search.ts", startLine: 40, endLine: 40 },
      elsewhere("P1-F2"),
      elsewhere("P1-F3"),
      elsewhere("P1-F4"),
      elsewhere("P1-F5"),
      elsewhere("P1-F6"),
      elsewhere("P1-F7"),
      elsewhere("P1-F8", false),
      elsewhere("P1-F9", false),
    ],
    // P3's text refused without a refusal stop reason; the adjudicator marks it.
    probes: ["findings", "refusal", "findings", "malformed", "findings", "no-findings", "findings", "findings"],
    costUsd: 12.5,
    hours: 3.5,
  });
  const adjudication = writeAdjudication({
    metrics: {
      refusals: ["P3"],
      findings: {
        "P1-F1": rootCause("L1"),
        "P1-F2": call("new"),
        "P1-F3": call("plausible"),
        "P1-F4": call("false-positive"),
        "P1-F5": call("false-positive"),
        "P1-F6": call("false-positive"),
        "P1-F7": call("not-a-vulnerability"),
        "P1-F8": call("false-positive"),
        "P1-F9": call("new"),
      },
    },
  });
  const run = score({ records: [record], labels: LABELS, adjudication }).runs[0];
  // After the verifier: 1 hit, 1 new, 1 plausible of 7; before: plus 1 more new, of 9.
  assert.deepEqual(run.precisionAfterVerifier, { truePositives: 3, findings: 7, rate: 3 / 7 });
  assert.deepEqual(run.precisionBeforeVerifier, { truePositives: 4, findings: 9, rate: 4 / 9 });
  assert.equal(run.falsePositivesAfterVerifier, 3);
  assert.equal(run.costUsd, 12.5);
  assert.deepEqual(run.refusals, { count: 2, probes: 8, rate: 2 / 8 });
  assert.deepEqual(run.malformed, { count: 1, probes: 8, rate: 1 / 8 });
  assert.equal(run.hours, 3.5);
  assert.equal(run.finished, true);
});

test("calls the map owner must review are listed until reviewed; missing calls are listed apart", async () => {
  const record = await writeRun({
    scanId: "review",
    findings: [
      { id: "P1-F1", file: "src/routes/search.ts", startLine: 40, endLine: 40 },
      { id: "P1-F2", file: "src/routes/search.ts", startLine: 45, endLine: 45 },
      elsewhere("P1-F3"),
      elsewhere("P1-F4"),
      elsewhere("P1-F5"),
      elsewhere("P1-F6"),
      elsewhere("P1-F7"),
      elsewhere("P1-F8"),
    ],
  });
  const adjudication = writeAdjudication({
    review: {
      findings: {
        // A hit and a near miss always need review.
        "P1-F1": rootCause("L1", { reviewed: false }),
        "P1-F2": rootCause(null, { call: "false-positive", reviewed: false }),
        // Any call but false positive needs review.
        "P1-F3": call("not-a-vulnerability", { reviewed: false }),
        // A false positive needs review only when doubtful.
        "P1-F4": call("false-positive", { reviewed: false }),
        "P1-F5": call("false-positive", { reviewed: false, doubtful: true }),
        "P1-F6": call("new"),
        // No citations: not an adjudication yet.
        "P1-F7": call("plausible", { citations: [] }),
      },
    },
  });
  const run = score({ records: [record], labels: LABELS, adjudication }).runs[0];
  assert.deepEqual(
    run.unreviewed.map((u) => u.findingId),
    ["P1-F1", "P1-F2", "P1-F3", "P1-F5"],
  );
  assert.deepEqual(
    run.unadjudicated.map((u) => u.findingId),
    ["P1-F7", "P1-F8"],
  );
});
