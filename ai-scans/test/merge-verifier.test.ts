import assert from "node:assert/strict";
import { test } from "node:test";

import { lineage } from "../src/lineage.ts";
import { replayScan } from "../src/replay.ts";
import type { ScanInput } from "../src/scan.ts";
import { readRecord, tempDir, unattendedConfig, validFinding } from "./helpers.ts";
import type { Reply, Stages } from "./staged.ts";
import {
  confirmed,
  findings,
  h,
  hypotheses,
  LOGIN,
  LOGIN_PATH,
  merges,
  promptOf,
  refuted,
  scan,
  slice,
  slices,
} from "./staged.ts";

// The login SQLi moved to other lines; within 10 lines of line 5 counts as the same place.
const at = (line: number, extra: object = {}) => ({ ...validFinding, startLine: line, endLine: line, ...extra });

// Triage gives these hypotheses on the login slice; each is iterated for one pass.
function onePassEach(list: ReturnType<typeof h>[], iteration: (hypothesisId: string) => Reply, more: Stages = {}) {
  return (overrides: Partial<ScanInput> = {}) =>
    scan(
      { triage: () => hypotheses(list), iteration: (id) => iteration(id), ...more },
      {
        configuration: unattendedConfig({
          slices: [LOGIN],
          iteration: { ...unattendedConfig().iteration, passMax: 1 },
        }),
        ...overrides,
      },
    );
}

test("findings in the same file, attack focus and within 10 lines merge by rule, and the decision is recorded", async () => {
  const run = onePassEach([h("injection", 0.9), h("injection", 0.8)], (id) => findings([id === "H1" ? at(5) : at(14)]));
  const { result, ofType } = await run();
  // P1 triage, P2 H1's pass, P3 its verifier, P4 H2's pass, P5 its verifier.
  assert.deepEqual(
    result.findings.map((f) => [f.id, f.mergedFrom, f.mergedProbes]),
    [["P2-F1", ["P2-F1", "P4-F1"], ["P2", "P4"]]],
  );
  assert.deepEqual(ofType("merge.decision"), [
    {
      by: "rule",
      keptId: "P2-F1",
      mergedIds: ["P4-F1"],
      reason: "same file routes/login.ts and attack focus injection; lines 5-5 and 14-14 are within 10 lines",
      probeId: null,
    },
  ]);
});

const SEARCH_FINDING = at(1, {
  file: "routes/search.ts",
  citations: [{ file: "routes/search.ts", startLine: 1, endLine: 1, quote: "export const x = 1" }],
});
const XSS_FINDING = at(40, { attackFocus: "xss", cwe: "CWE-79", citations: validFinding.citations });

test("findings the rule keeps apart merge when the model judges they share a root cause", async () => {
  let offered: string[] = [];
  const run = onePassEach(
    [h("injection", 0.9), h("injection", 0.8), h("xss", 0.7)],
    (id) => findings([id === "H1" ? at(5) : id === "H2" ? SEARCH_FINDING : XSS_FINDING]),
    {
      merge: (ids) => {
        offered = ids;
        return merges([{ findingIds: ["P4-F1", "P2-F1"], rootCause: "both routes build SQL with one shared helper" }]);
      },
    },
  );
  const { result, ofType } = await run();
  // P2, P4 and P6 are the passes; P3, P5 and P7 their verifiers; P8 the merge probe.
  assert.deepEqual(offered, ["P2-F1", "P4-F1", "P6-F1"]);
  assert.deepEqual(
    result.findings.map((f) => [f.id, f.mergedFrom]),
    [
      ["P2-F1", ["P2-F1", "P4-F1"]],
      ["P6-F1", ["P6-F1"]],
    ],
  );
  assert.deepEqual(ofType("merge.decision"), [
    {
      by: "model",
      keptId: "P2-F1",
      mergedIds: ["P4-F1"],
      reason: "both routes build SQL with one shared helper",
      probeId: "P8",
    },
  ]);
});

test("a model merge naming a finding it was not offered is malformed and merges nothing", async () => {
  const bad = merges([{ findingIds: ["P2-F1", "P9-F9"], rootCause: "made up" }]);
  const run = onePassEach(
    [h("injection", 0.9), h("injection", 0.8)],
    (id) => findings([id === "H1" ? at(5) : SEARCH_FINDING]),
    { merge: () => bad },
  );
  const { result, ofType } = await run();
  assert.equal(result.probes.at(-1)!.outcome, "malformed");
  assert.deepEqual(ofType("merge.decision"), []);
  assert.equal(result.findings.length, 2);
});

// One hypothesis with up to 3 passes, each finding the login SQLi.
function threePasses(verifier: (findingId: string) => Reply) {
  return scan(
    { triage: () => hypotheses([h("injection", 0.9)]), iteration: () => findings([at(5)]), verifier },
    {
      configuration: unattendedConfig({
        slices: [LOGIN],
        iteration: { ...unattendedConfig().iteration, passMax: 3 },
      }),
    },
  );
}

test("the verifier probe confirming a finding with its source-to-sink path stops the hypothesis", async () => {
  const { result, ofType, endpoint } = await threePasses(() => confirmed());
  assert.deepEqual(ofType("iteration.stopped"), [
    { hypothesisId: "H1", reason: "verifier-accepted", passes: 1, newFindings: ["P2-F1"] },
  ]);
  const verifierProbe = ofType("probe.started").find((p) => p.kind === "verifier");
  assert.deepEqual([verifierProbe.probeId, verifierProbe.findingId, verifierProbe.hypothesisId], ["P3", "P2-F1", "H1"]);
  // A fresh context: the verifier's first request holds only its own prompt, which assumes the finding is false.
  const request = endpoint.requests.find((r) => r.tools.some((t) => t.name === "report_verdict"))!;
  assert.equal(request.messages.length, 1);
  assert.match(promptOf(request), /Assume it is false/);
  assert.match(promptOf(request), /sequelize\.query/);

  assert.deepEqual(result.findings[0].verdict, {
    accepted: true,
    reason: "the email reaches the raw query unescaped",
    probeId: "P3",
    sourceToSink: LOGIN_PATH,
  });
  assert.deepEqual(ofType("scan.finished")[0].verification, { merged: 1, accepted: 1, citationFlagged: 0 });
});

test("a refuted finding does not stop the hypothesis and stays in the list, not accepted", async () => {
  const { result, ofType } = await threePasses(() => refuted());
  assert.equal(ofType("iteration.stopped")[0].reason, "pass-max");
  // Later passes found the same place again, so only the first finding was verified.
  assert.deepEqual(
    ofType("verifier.verdict").map((v) => [v.findingId, v.accepted, v.reason]),
    [["P2-F1", false, "the input is sanitised before the query"]],
  );
  assert.deepEqual(
    result.findings.map((f) => [f.id, f.verdict.accepted, f.mergedFrom]),
    [["P2-F1", false, ["P2-F1", "P4-F1", "P5-F1"]]],
  );
  assert.deepEqual(ofType("scan.finished")[0].verification, { merged: 1, accepted: 0, citationFlagged: 0 });
});

test("a confirmation without a source-to-sink path is malformed, so the finding is not verified", async () => {
  const { result } = await threePasses(() => confirmed("trust me", []));
  assert.deepEqual(
    result.probes.filter((p) => p.probeId === "P3"),
    [{ probeId: "P3", outcome: "malformed" }],
  );
  assert.equal(result.findings[0].verdict.accepted, false);
  assert.match(result.findings[0].verdict.reason, /not verified: the verifier probe ended malformed/);
});

test("the citation check flags a missing file, lines out of range and a quote mismatch; flagged findings stay", async () => {
  const cite = (file: string, startLine: number, endLine: number, quote: string) => ({
    file,
    startLine,
    endLine,
    quote,
  });
  const finding = at(5, {
    citations: [
      cite("routes/login.ts", 5, 5, "return   sequelize.query(`SELECT * FROM Users"),
      cite("routes/missing.ts", 1, 1, "anything"),
      cite("routes/login.ts", 40, 41, "beyond the end"),
      cite("routes/login.ts", 3, 4, "const password = req.body.password"),
    ],
  });
  const run = onePassEach([h("injection", 0.9)], () => findings([finding]));
  const { result, ofType } = await run();
  const flags = [
    { citation: 1, flag: "missing-file", detail: "routes/missing.ts: no such file or directory" },
    {
      citation: 2,
      flag: "lines-out-of-range",
      detail: "routes/login.ts has 7 lines; the citation names 40-41",
    },
    { citation: 3, flag: "quote-mismatch", detail: "the quote is not in routes/login.ts:3-4" },
  ];
  assert.deepEqual(result.findings[0].citationFlags, flags);
  assert.deepEqual(ofType("citation.check"), [{ findingId: "P2-F1", citations: 4, flags }]);
  assert.deepEqual(ofType("scan.finished")[0].verification, { merged: 1, accepted: 0, citationFlagged: 1 });
});

// H1 (login injection) is refuted and finds the same place on every pass (rule merges); H3 (search injection)
// shares its root cause (model merge); H2 (login XSS) is confirmed.
const unattended: Stages = {
  recon: () => slices([slice("Login", 1), slice("Search", 2, ["routes/search.ts"])]),
  triage: (sliceId) => hypotheses(sliceId === "S1" ? [h("injection", 0.9), h("xss", 0.8)] : [h("injection", 0.9)]),
  iteration: (id, pass) =>
    findings(id === "H1" ? [at(5 + pass)] : id === "H2" ? [XSS_FINDING] : pass === 1 ? [SEARCH_FINDING] : []),
  verifier: (findingId) => (findingId === "P4-F1" ? refuted() : confirmed()),
  merge: () => merges([{ findingIds: ["P4-F1", "P9-F1"], rootCause: "one shared query helper" }]),
};

test("a replay of an unattended scan reaches the same merged, citation-checked and verified findings", async () => {
  const original = await scan(unattended);
  assert.ok(original.ofType("merge.decision").some((d) => d.by === "rule"));
  assert.ok(original.ofType("merge.decision").some((d) => d.by === "model"));
  assert.ok(original.result.findings.some((f) => f.verdict.accepted));
  assert.ok(original.result.findings.some((f) => !f.verdict.accepted));

  const replay = await replayScan({ recordDir: original.result.recordDir, recordsDir: tempDir() });
  assert.deepEqual(replay.findings, original.result.findings);
  const replayed = readRecord(replay.recordDir).events;
  for (const type of ["merge.decision", "citation.check", "verifier.verdict"])
    assert.deepEqual(
      replayed.filter((e) => e.type === type).map((e) => e.data),
      original.ofType(type),
      `${type} events differ on replay`,
    );
});

test("lineage shows a finding's verdict, citation check and merge decisions before its probe", async () => {
  const { result } = await scan(unattended);
  const kept = result.findings.find((f) => f.mergedFrom.length > 2)!;
  const steps = lineage(result.recordDir, kept.id);
  const kinds = steps.map((s) => s.kind);
  assert.deepEqual(kinds.slice(0, 4), ["finding", "verdict", "probe", "citation"]);
  assert.deepEqual(
    steps.filter((s) => s.kind === "merge").map((s) => s.summary.split(":")[0]),
    ["rule merge", "rule merge", "rule merge", "model merge"],
  );
  assert.match(steps[1].summary, /not accepted/);
  assert.match(steps[2].summary, /verifier probe/);
  assert.match(steps[3].summary, /no citation flags/);
});
