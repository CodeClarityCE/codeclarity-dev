import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import type { ModelEndpoint } from "../src/endpoint.ts";
import { scriptedEndpoint, text } from "../src/endpoints/fake.ts";
import { probeMemory, readCandidates } from "../src/memorisation.ts";
import { readScanRecord } from "../src/record.ts";
import { score } from "../src/score.ts";
import { smokeConfig, tempDir } from "./helpers.ts";
import { LABELS, writeAdjudication, writeRun } from "./scoring-records.ts";

// A fake endpoint that says it is Opus, so the record names the model the labels are keyed by.
function opusLike(replies: string[], usage = { inputTokens: 1000, outputTokens: 500 }) {
  const fake = scriptedEndpoint({ replies: replies.map((r) => ({ content: [text(r)], usage })) });
  const endpoint: ModelEndpoint & { requests: typeof fake.requests } = {
    ...fake,
    settings: { ...fake.settings, provider: "anthropic", model: "claude-opus-5-5" },
  };
  return endpoint;
}

test("the memorisation probe asks an open question, then each candidate on its own, with no tools", async () => {
  const candidates = join(tempDir(), "candidates.txt");
  writeFileSync(candidates, "# advisories to ask about\nGHSA-made-up0-0001\n\nSQL injection in the search route\n");
  const endpoint = opusLike(["I recall a SQL injection in search.", "Yes: routes/search.ts.", "I do not know it."]);
  const recordsDir = tempDir("ai-scans-mem-");
  const result = await probeMemory({
    configuration: smokeConfig(),
    candidates: readCandidates(candidates),
    endpoint,
    recordsDir,
  });

  assert.equal(endpoint.requests.length, 3);
  for (const request of endpoint.requests) {
    assert.deepEqual(request.tools, []);
    // Each question is a fresh conversation, so one candidate never hints at another.
    assert.equal(request.messages.length, 1);
    assert.match(JSON.stringify(request.messages), /fixture/);
  }
  assert.match(JSON.stringify(endpoint.requests[1].messages), /GHSA-made-up0-0001/);
  assert.doesNotMatch(JSON.stringify(endpoint.requests[1].messages), /search route/);
  assert.deepEqual(
    result.answers.map((a) => [a.candidate, a.text]),
    [
      [null, "I recall a SQL injection in search."],
      ["GHSA-made-up0-0001", "Yes: routes/search.ts."],
      ["SQL injection in the search route", "I do not know it."],
    ],
  );

  // A hash-chained record outside the repo, its spend counted like a scan's.
  const { header, events } = readScanRecord(result.recordDir);
  assert.equal(header.recordFormat, "ai-scan-memorisation/1");
  assert.equal(header.mode, "memorisation");
  assert.equal(header.endpoint.model, "claude-opus-5-5");
  assert.ok(header.promptTemplate.sha256);
  assert.equal(events.filter((e) => e.type === "model.exchange").length, 3);
  assert.ok(events.every((e) => e.type !== "model.exchange" || e.data.costUsd > 0));
  assert.deepEqual(events.at(-1)!.data.answers, result.answers);
  assert.doesNotMatch(JSON.stringify(events), /fake-secret-token/);
});

test("the memorisation probe does not start when it could pass the hosted total cap", async () => {
  const endpoint = opusLike(["unused"]);
  await assert.rejects(
    probeMemory({
      configuration: smokeConfig({ budget: { runCapUsd: 10, probeReserveUsd: 2, hostedTotalCapUsd: 1 } }),
      candidates: [],
      endpoint,
      recordsDir: tempDir("ai-scans-mem-"),
    }),
    /hosted total cap/,
  );
  assert.equal(endpoint.requests.length, 0);
});

test("score reads the memorisation record named in the labels and checks it is the same model's", async () => {
  const recordsDir = tempDir("ai-scans-mem-");
  const probe = await probeMemory({
    configuration: smokeConfig(),
    candidates: ["GHSA-made-up0-0001"],
    endpoint: opusLike(["open answer", "candidate answer"]),
    recordsDir,
  });
  const run = await writeRun({ scanId: "with-probe" });
  const labels = (probeRecord: string) => {
    const path = join(tempDir(), "labels.json");
    // The fixture labels, with Opus's probe record pointing at the given one.
    const base = JSON.parse(readFileSync(LABELS, "utf8"));
    base.memorisation["claude-opus-5-5"].probeRecord = probeRecord;
    writeFileSync(path, JSON.stringify(base));
    return path;
  };
  const adjudication = writeAdjudication({});
  const report = score({ records: [run], labels: labels(probe.recordDir), adjudication });
  assert.deepEqual(report.models[0].memorisationRecord, {
    probeRecord: probe.recordDir,
    found: true,
    questions: 2,
  });

  // A record of another model is refused.
  const other = await probeMemory({
    configuration: smokeConfig(),
    candidates: [],
    endpoint: scriptedEndpoint({ replies: [{ content: [text("open answer")] }] }),
    recordsDir,
  });
  assert.throws(
    () => score({ records: [run], labels: labels(other.recordDir), adjudication }),
    /memorisation record .* is for fake-model, not claude-opus-5-5/,
  );

  // A missing record is reported, not fatal.
  const missing = score({ records: [run], labels: labels(join(recordsDir, "nowhere")), adjudication });
  assert.equal(missing.models[0].memorisationRecord.found, false);
});
