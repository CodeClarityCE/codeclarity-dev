import assert from "node:assert/strict";
import { test } from "node:test";

import type { Checkpoint, CheckpointDecision } from "../src/driver.ts";
import { passDecision } from "../src/driver.ts";
import { scriptedDriver } from "../src/drivers/scripted.ts";
import type { ScanConfiguration } from "../src/config.ts";
import type { CheckedFinding } from "../src/findings.ts";
import { lineage } from "../src/lineage.ts";
import { replayScan } from "../src/replay.ts";
import { unattendedDriver } from "../src/drivers/unattended.ts";
import { refutingVerifier, tempDir, unattendedConfig, validFinding } from "./helpers.ts";
import { confirmed, findings, h, hypotheses, LOGIN, promptOf, refuted, scan, SEARCH } from "./staged.ts";

const companionConfig = (overrides: Partial<ScanConfiguration> = {}) =>
  unattendedConfig({ mode: "companion", slices: [LOGIN, SEARCH], ...overrides });
// One pass per hypothesis, so each iterated hypothesis is one probe.
const onePass = (overrides: Partial<ScanConfiguration> = {}) =>
  companionConfig({ iteration: { ...companionConfig().iteration, passMax: 1 }, ...overrides });

// Answers each checkpoint kind from its own list, in order; kinds without answers pass.
function byKind(answers: Partial<Record<Checkpoint["kind"], Array<(cp: any) => CheckpointDecision>>>) {
  const used: Record<string, number> = {};
  return (cp: Checkpoint): CheckpointDecision => {
    const i = (used[cp.kind] = (used[cp.kind] ?? -1) + 1);
    const answer = answers[cp.kind]?.[i];
    if (answer) return answer(cp);
    return passDecision(cp);
  };
}

test("the recon checkpoint edits the slice list: removed, changed and added slices are what triage probes", async () => {
  const driver = scriptedDriver(
    byKind({
      recon: [
        (cp) => {
          assert.deepEqual(
            cp.slices.map((s: { id: string }) => s.id),
            ["S1", "S2"],
          );
          return {
            kind: "recon",
            remove: ["S2"],
            change: [{ ...LOGIN, entryPoints: ["routes/login.ts", "routes/search.ts"] }],
            add: [{ title: "Basket", entryPoints: ["routes/basket.ts"], description: "user's basket" }],
            guidance: [],
          };
        },
      ],
    }),
  );
  const { ofType } = await scan(
    { triage: () => hypotheses([]) },
    { configuration: companionConfig(), driver, verifier: refutingVerifier },
  );

  assert.deepEqual(
    ofType("probe.started").map((p) => [p.kind, p.sliceId]),
    [
      ["triage", "S1"],
      ["triage", "S3"],
    ],
  );
  assert.deepEqual(
    ofType("recon.edit").map((e) => [e.action, e.sliceId]),
    [
      ["removed", "S2"],
      ["changed", "S1"],
      ["added", "S3"],
    ],
  );
  const added = ofType("recon.slice").find((s) => s.sliceId === "S3")!;
  assert.equal(added.source, "user");
  assert.equal(added.kept, true);
  assert.deepEqual(added.entryPoints, ["routes/basket.ts"]);
  const checkpoint = ofType("checkpoint").find((c) => c.kind === "recon")!;
  assert.deepEqual(checkpoint.decision.remove, ["S2"]);
});

test("before each pass the driver can continue, stop the hypothesis, redirect it, or stop iteration", async () => {
  const redirect = { attackFocus: "ssrf", reason: "the login route fetches an avatar URL" };
  const driver = scriptedDriver(
    byKind({
      iteration: [
        () => ({ kind: "iteration", action: "continue", guidance: [] }),
        () => ({ kind: "iteration", action: "redirect", redirect, guidance: [] }),
        () => ({ kind: "iteration", action: "continue", guidance: [] }),
        () => ({ kind: "iteration", action: "stop", guidance: [] }),
        () => ({ kind: "iteration", action: "stop-all", guidance: [] }),
      ],
    }),
  );
  const { ofType } = await scan(
    {
      triage: () => hypotheses([h("injection", 0.9), h("xss", 0.8)]),
      iteration: () => findings([]),
    },
    {
      configuration: companionConfig({
        slices: [LOGIN],
        iteration: { ...companionConfig().iteration, passMax: 3, stopAfterPassesWithNothingNew: 3 },
      }),
      driver,
      verifier: refutingVerifier,
    },
  );

  assert.deepEqual(
    driver.seen.filter((c) => c.kind === "iteration").map((c) => [c.hypothesis.id, c.pass, c.queued.map((q) => q.id)]),
    [
      ["H1", 1, ["H2"]],
      ["H1", 2, ["H2"]],
      ["H3", 1, ["H2"]],
      ["H3", 2, ["H2"]],
      ["H2", 1, []],
    ],
  );
  assert.deepEqual(
    ofType("probe.started").map((p) => [p.kind, p.hypothesisId ?? null, p.attackFocus, p.startedBy]),
    [
      ["triage", null, "open", "scan"],
      ["iteration", "H1", "injection", "scan"],
      ["iteration", "H3", "ssrf", "user"],
    ],
  );
  const h3 = ofType("hypothesis").find((x) => x.hypothesisId === "H3")!;
  assert.deepEqual([h3.source, h3.sliceId, h3.redirectedFrom], ["user", "S1", "H1"]);
  assert.deepEqual(
    ofType("iteration.decision")
      .filter((d) => d.hypothesisId === "H3")
      .map((d) => [d.iterate, d.reason]),
    [[true, "redirected from H1 at an iteration checkpoint"]],
  );
  assert.deepEqual(
    ofType("iteration.stopped").map((s) => [s.hypothesisId, s.reason, s.passes]),
    [
      ["H1", "user-redirected", 1],
      ["H3", "user-stopped", 1],
      ["H2", "user-stopped", 0],
    ],
  );
});

const SEARCH_FINDING = {
  ...validFinding,
  file: "routes/search.ts",
  startLine: 1,
  endLine: 1,
  attackFocus: "xss",
  cwe: "CWE-79",
  citations: [{ file: "routes/search.ts", startLine: 1, endLine: 1, quote: "export const x = 1" }],
};

test("the findings checkpoint, after the verifier, rejects one finding and accepts one the verifier refuted", async () => {
  const driver = scriptedDriver(
    byKind({
      findings: [
        (cp) => {
          assert.deepEqual(
            cp.findings.map((f: CheckedFinding) => [f.id, f.verdict.accepted]),
            [
              ["P2-F1", false],
              ["P2-F2", false],
            ],
          );
          return { kind: "findings", rejected: ["P2-F1"], accepted: ["P2-F2"], guidance: [] };
        },
      ],
    }),
  );
  const { result, ofType } = await scan(
    {
      triage: () => hypotheses([h("injection", 0.9)]),
      iteration: () => findings([validFinding, SEARCH_FINDING]),
    },
    { configuration: onePass({ slices: [LOGIN] }), driver, verifier: refutingVerifier },
  );
  assert.deepEqual(
    result.findings.map((f) => [f.id, f.verdict.accepted, f.review]),
    [["P2-F2", false, "user-accepted"]],
  );
  assert.deepEqual(ofType("scan.finished")[0].findings, JSON.parse(JSON.stringify(result.findings)));
});

const guide = (kind: "slice" | "hypothesis" | "finding", id: string, text: string) => ({
  target: { kind, id },
  text,
  author: "map owner",
});

test("guidance reaches the later probes on its slice, hypothesis or finding, and only those", async () => {
  const driver = scriptedDriver(
    byKind({
      recon: [
        () => ({
          kind: "recon",
          remove: [],
          change: [],
          add: [],
          guidance: [guide("slice", "S1", "raw queries live in models/")],
        }),
      ],
      triage: [
        () => ({
          kind: "triage",
          accept: [],
          reject: [],
          add: [],
          guidance: [guide("hypothesis", "H2", "the search term is echoed")],
        }),
      ],
      iteration: [
        () => ({ kind: "iteration", action: "continue", guidance: [] }),
        (cp) => {
          assert.deepEqual(
            cp.findings.map((f: { id: string }) => f.id),
            ["P3-F1"],
          );
          return {
            kind: "iteration",
            action: "continue",
            guidance: [guide("finding", "P3-F1", "look for a second sink next to this one")],
          };
        },
      ],
    }),
  );
  const { ofType, endpoint } = await scan(
    {
      triage: (sliceId) => hypotheses([h(sliceId === "S1" ? "injection" : "xss", 0.9)]),
      iteration: (hypothesisId) => findings(hypothesisId === "H1" ? [validFinding] : []),
    },
    { configuration: companionConfig({ iteration: { ...companionConfig().iteration, passMax: 2 } }), driver },
  );

  assert.deepEqual(
    ofType("guidance").map((g) => [g.guidanceId, g.author, g.target, g.checkpoint]),
    [
      ["G1", "map owner", { kind: "slice", id: "S1" }, "recon"],
      ["G2", "map owner", { kind: "hypothesis", id: "H2" }, "triage"],
      ["G3", "map owner", { kind: "finding", id: "P3-F1" }, "iteration"],
    ],
  );
  assert.deepEqual(
    ofType("probe.started").map((p) => [p.probeId, p.kind, p.hypothesisId ?? null, p.guidance]),
    [
      ["P1", "triage", null, ["G1"]],
      ["P2", "triage", null, []],
      ["P3", "iteration", "H1", ["G1"]],
      ["P4", "verifier", "H1", ["G1"]],
      ["P5", "iteration", "H1", ["G1", "G3"]],
      ["P6", "iteration", "H2", ["G2"]],
      ["P7", "iteration", "H2", ["G2"]],
    ],
  );
  const prompts = endpoint.requests.map(promptOf);
  const withG3 = prompts.filter((p) => p.includes("look for a second sink next to this one"));
  assert.equal(withG3.length, 1);
  assert.match(withG3[0], /Hypothesis H1/);
  assert.match(withG3[0], /Pass 2/);
  assert.match(withG3[0], /G1 \(on slice S1, from map owner\): raw queries live in models\//);
  assert.ok(!prompts.find((p) => p.includes("Slice S2"))!.includes("Guidance from"));
});

test("time at each checkpoint is recorded, and the total is in scan.finished", async () => {
  let t = Date.parse("2026-12-04T10:00:00Z");
  const minutes = { recon: 5, triage: 10, iteration: 2, findings: 7 };
  const driver = scriptedDriver((cp) => {
    t += minutes[cp.kind] * 60_000;
    return passDecision(cp);
  });
  const { result, ofType } = await scan(
    { triage: () => hypotheses([h("injection", 0.9)]), iteration: () => findings([]) },
    { configuration: onePass({ slices: [LOGIN] }), driver, verifier: refutingVerifier, now: () => new Date(t) },
  );
  assert.deepEqual(
    ofType("checkpoint").map((c) => [c.kind, c.timeSpentMs]),
    [
      ["recon", 300_000],
      ["triage", 600_000],
      ["iteration", 120_000],
      ["findings", 420_000],
    ],
  );
  assert.equal(ofType("scan.finished")[0].checkpointTimeMs, 1_440_000);
  assert.equal(result.checkpointTimeMs, 1_440_000);
});

test("the triage checkpoint accepts a weak hypothesis, rejects a strong one and adds one the user starts", async () => {
  const driver = scriptedDriver(
    byKind({
      triage: [
        (cp) => {
          assert.deepEqual(
            cp.hypotheses.map((x: { id: string; likelihood: number }) => [x.id, x.likelihood]),
            [
              ["H1", 0.9],
              ["H2", 0.1],
            ],
          );
          return {
            kind: "triage",
            accept: ["H2"],
            reject: ["H1"],
            add: [{ sliceId: "S1", attackFocus: "path-traversal", reason: "the login route reads a template file" }],
            guidance: [],
          };
        },
      ],
    }),
  );
  const { ofType } = await scan(
    {
      triage: () => hypotheses([h("injection", 0.9), h("xss", 0.1)]),
      iteration: () => findings([]),
    },
    { configuration: onePass({ slices: [LOGIN] }), driver, verifier: refutingVerifier },
  );

  assert.deepEqual(
    ofType("iteration.decision").map((d) => [d.hypothesisId, d.iterate, d.reason]),
    [
      ["H1", false, "rejected at the triage checkpoint"],
      ["H2", true, "accepted at the triage checkpoint"],
      ["H3", true, "added at the triage checkpoint"],
    ],
  );
  const added = ofType("hypothesis").find((x) => x.hypothesisId === "H3")!;
  assert.deepEqual([added.source, added.sliceId, added.attackFocus], ["user", "S1", "path-traversal"]);
  assert.deepEqual(
    ofType("probe.started")
      .filter((p) => p.kind === "iteration")
      .map((p) => [p.hypothesisId, p.attackFocus, p.startedBy]),
    [
      ["H3", "path-traversal", "user"],
      ["H2", "xss", "scan"],
    ],
  );
});

// A companion scan that uses a user slice, a user hypothesis, guidance and a findings accept.
async function steeredScan() {
  const driver = scriptedDriver(
    byKind({
      recon: [
        () => ({
          kind: "recon",
          remove: [],
          change: [],
          add: [{ title: "Search again", entryPoints: ["routes/search.ts"], description: "user slice" }],
          guidance: [],
        }),
      ],
      triage: [
        () => ({
          kind: "triage",
          accept: [],
          reject: [],
          add: [{ sliceId: "S3", attackFocus: "xss", reason: "the term is echoed back" }],
          guidance: [],
        }),
      ],
      iteration: [
        () => ({ kind: "iteration", action: "continue", guidance: [] }),
        () => ({ kind: "iteration", action: "continue", guidance: [guide("hypothesis", "H1", "check the ORM")] }),
      ],
      findings: [() => ({ kind: "findings", rejected: [], accepted: ["P4-F1"], guidance: [] })],
    }),
  );
  return scan(
    {
      triage: (sliceId) => hypotheses(sliceId === "S1" ? [h("injection", 0.9)] : []),
      iteration: (hypothesisId) => findings([hypothesisId === "H1" ? validFinding : SEARCH_FINDING]),
      verifier: (findingId) => (findingId === "P6-F1" ? confirmed() : refuted()),
    },
    { configuration: onePass(), driver },
  );
}

test("a companion scan record replays to the same findings, and lineage shows the user's part", async () => {
  const { result } = await steeredScan();
  assert.deepEqual(
    result.findings.map((f) => [f.id, f.sliceId, f.verdict.accepted, f.review ?? null]),
    [
      ["P4-F1", "S3", false, "user-accepted"],
      ["P6-F1", "S1", true, null],
    ],
  );

  const replay = await replayScan({ recordDir: result.recordDir, recordsDir: tempDir() });
  assert.deepEqual(replay.findings, result.findings);
  assert.deepEqual(replay.probes, result.probes);

  const search = lineage(result.recordDir, "P4-F1").map((s) => [s.kind, s.summary]);
  assert.ok(search.some(([k, s]) => k === "probe" && /P4 started by user/.test(s)));
  assert.ok(search.some(([k, s]) => k === "hypothesis" && /H2 xss \(user\)/.test(s)));
  assert.ok(search.some(([k, s]) => k === "slice" && s === "S3 Search again"));
  const login = lineage(result.recordDir, "P6-F1").map((s) => [s.kind, s.summary]);
  assert.ok(login.some(([k, s]) => k === "guidance" && s === "G1 on hypothesis H1 from map owner: check the ORM"));
});

test("a decision the scan cannot apply stops the scan with the reason", async () => {
  const driver = scriptedDriver(
    byKind({
      triage: [
        () => ({
          kind: "triage",
          accept: ["H9"],
          reject: [],
          add: [{ sliceId: "S1", attackFocus: "rce", reason: "x" }],
          guidance: [guide("finding", "P1-F1", "x")],
        }),
      ],
    }),
  );
  await assert.rejects(
    scan(
      { triage: () => hypotheses([h("injection", 0.9)]) },
      { configuration: onePass({ slices: [LOGIN] }), driver, verifier: refutingVerifier },
    ),
    /triage decision cannot be applied: unknown hypothesis H9; attack focus rce is not in the catalog; guidance names unknown finding P1-F1/,
  );
});

test("the unattended driver passes every companion checkpoint without changing the scan", async () => {
  const stages = {
    triage: () => hypotheses([h("injection", 0.9), h("xss", 0.1)]),
    iteration: () => findings([validFinding]),
  };
  const companion = await scan(stages, {
    configuration: onePass({ slices: [LOGIN] }),
    driver: unattendedDriver(),
    verifier: refutingVerifier,
  });
  const unattended = await scan(stages, {
    configuration: onePass({ slices: [LOGIN], mode: "unattended" }),
    verifier: refutingVerifier,
  });
  assert.deepEqual(companion.result.findings, unattended.result.findings);
  assert.deepEqual(companion.result.probes, unattended.result.probes);
  assert.deepEqual(
    companion.ofType("checkpoint").map((c) => c.kind),
    ["recon", "triage", "iteration", "findings"],
  );
  assert.deepEqual(
    unattended.ofType("checkpoint").map((c) => c.kind),
    ["findings"],
  );
});
