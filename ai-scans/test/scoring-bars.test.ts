import assert from "node:assert/strict";
import { test } from "node:test";

import type { OutcomeRunSpec } from "./scoring-records.ts";
import { QWEN, scoreRuns } from "./scoring-records.ts";

// The bar's pass or fail for one unattended run of the given model.
async function bar(id: string, spec: Partial<OutcomeRunSpec>) {
  const report = await scoreRuns([{ scanId: `bar-${id}`, ...spec }]);
  const found = report.models[0].bars.find((b) => b.id === id);
  assert.ok(found, `no bar ${id}`);
  return found.pass;
}

test("finds: one known vulnerability after the verifier passes; only possibly remembered ones do not", async () => {
  assert.equal(await bar("finds", { found: ["L1"] }), true);
  // Opus knew L2 in the memorisation probe.
  assert.equal(await bar("finds", { found: ["L2"] }), false);
  assert.equal(await bar("finds", { found: ["L2"], endpoint: QWEN }), true);
  assert.equal(await bar("finds", { found: [] }), false);
});

test("precision after the verifier: 1 in 3 new, plausible or hit passes, 1 in 4 fails", async () => {
  assert.equal(await bar("precision", { found: ["L1"], newFindings: 0, falsePositives: 2 }), true);
  assert.equal(await bar("precision", { found: ["L1"], newFindings: 0, falsePositives: 3 }), false);
});

test("noise: 10 false positives after the verifier pass, 11 fail", async () => {
  assert.equal(await bar("noise", { newFindings: 10, falsePositives: 10 }), true);
  assert.equal(await bar("noise", { newFindings: 10, falsePositives: 11 }), false);
});

test("cost: $50 passes, a cent more fails (Opus only)", async () => {
  assert.equal(await bar("cost", { costUsd: 50 }), true);
  assert.equal(await bar("cost", { costUsd: 50.01 }), false);
  const qwen = await scoreRuns([{ scanId: "qwen-cost", endpoint: QWEN }]);
  assert.equal(
    qwen.models[0].bars.some((b) => b.id === "cost"),
    false,
  );
});

test("refusals: under 1 in 5 probes passes, exactly 1 in 5 fails", async () => {
  const six = ["refusal", "findings", "findings", "findings", "findings", "findings"];
  assert.equal(await bar("refusals", { probes: six }), true);
  assert.equal(await bar("refusals", { probes: six.slice(1, 5).concat("refusal") }), false);
  assert.equal(await bar("refusals", { probes: six, endpoint: QWEN }), true);
});

test("time (Qwen): a finished scan within 12 hours passes; longer, or cut short by a cap, fails", async () => {
  assert.equal(await bar("time", { endpoint: QWEN, hours: 12 }), true);
  assert.equal(await bar("time", { endpoint: QWEN, hours: 12.01 }), false);
  assert.equal(await bar("time", { endpoint: QWEN, hours: 3, stopped: "wall-clock-cap" }), false);
});

test("malformed (Qwen): 1 in 10 probes passes, 2 in 10 fail", async () => {
  const ten = (n: number) => Array.from({ length: 10 }, (_, i) => (i < n ? "malformed" : "findings"));
  assert.equal(await bar("malformed", { endpoint: QWEN, probes: ten(1) }), true);
  assert.equal(await bar("malformed", { endpoint: QWEN, probes: ten(2) }), false);
});

test("an invalid run fails every bar, since its numbers do not count", async () => {
  const report = await scoreRuns([
    { scanId: "invalid", hypotheses: [{ id: "H1", sliceId: "S1", attackFocus: "injection", passes: 5 }] },
  ]);
  assert.deepEqual(
    report.models[0].bars.map((b) => b.pass),
    [false, false, false, false, false],
  );
});
