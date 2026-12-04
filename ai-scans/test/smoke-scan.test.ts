import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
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
  sha256,
  smokeConfig,
  tempDir,
  validFinding,
} from "./helpers.ts";

const PROMPTS_DIR = join(import.meta.dirname, "..", "prompts");

test("a smoke scan with the fake endpoint writes a scan record with every pin and a chained event stream", async () => {
  const archive = makeArchive({ "routes/login.ts": LOGIN_TS, "package.json": "{}" });
  const config = smokeConfig();
  const endpoint = scriptedEndpoint({
    replies: [
      {
        content: [toolUse("read_file", { path: "routes/login.ts" })],
        stopReason: "tool_use",
        usage: { inputTokens: 1000, outputTokens: 200 },
      },
      {
        content: [toolUse("report_findings", { findings: [validFinding], observations: [] })],
        stopReason: "tool_use",
        usage: { inputTokens: 2000, outputTokens: 500, cacheReadTokens: 1000 },
      },
    ],
  });

  const result = await runScan({
    verifier: refutingVerifier,
    configuration: config,
    archive,
    endpoint,
    driver: unattendedDriver(),
    recordsDir: tempDir(),
  });
  const record = readRecord(result.recordDir);

  // Header pins
  const h = record.header;
  assert.equal(h.mode, "smoke");
  assert.equal(h.sourceState.repositoryUrl, config.target.repositoryUrl);
  assert.equal(h.sourceState.commit, config.target.commit);
  assert.equal(h.sourceState.diffSha256, null);
  assert.equal(h.sourceState.archiveSha256, sha256(readFileSync(archive)));
  assert.match(h.harness.commit, /^[0-9a-f]{40}$/);
  assert.equal(typeof h.harness.dirty, "boolean");
  assert.equal(h.promptTemplates.system.sha256, sha256(readFileSync(join(PROMPTS_DIR, "system.md"))));
  assert.equal(h.promptTemplates.probe.sha256, sha256(readFileSync(join(PROMPTS_DIR, "probe.md"))));
  assert.equal(h.endpoint.provider, "fake");
  assert.equal(h.endpoint.fallback, "off");
  assert.deepEqual(h.priceTable, config.priceTable);
  assert.deepEqual(h.configuration.attackFocusCatalog, config.attackFocusCatalog);
  assert.ok(h.scanId);

  // Every event carries the hash of the one before it; the first carries the header's.
  assert.equal(record.events[0].prevHash, sha256(record.headerBytes));
  for (let i = 1; i < record.lines.length; i++) {
    assert.equal(record.events[i].prevHash, sha256(record.lines[i - 1]), `event ${i} does not chain`);
    assert.equal(record.events[i].seq, i);
  }

  const types = record.events.map((e) => e.type);
  // The smoke configuration names the slice and focus, so recon and triage are skipped.
  assert.deepEqual(types, [
    "scan.started",
    "recon.slice",
    "hypothesis",
    "iteration.decision",
    "probe.started",
    "model.exchange",
    "tool.call",
    "model.exchange",
    "probe.finished",
    "verifier.verdict",
    "iteration.stopped",
    // The citation check reads the cited lines through the recorded read_file tool.
    "tool.call",
    "citation.check",
    "checkpoint",
    "scan.finished",
  ]);

  // Probe exchanges carry what cost and refusal accounting needs.
  const exchanges = record.events.filter((e) => e.type === "model.exchange");
  assert.equal(exchanges[0].data.responseId, "fake-msg-1");
  assert.equal(exchanges[0].data.servingModel, "fake-model");
  assert.equal(exchanges[0].data.stopReason, "tool_use");
  assert.equal(exchanges[0].data.usage.inputTokens, 1000);
  assert.equal(typeof exchanges[0].data.latencyMs, "number");
  // 1000 in at $4 plus 200 out at $20 per million tokens
  assert.equal(exchanges[0].data.costUsd, 0.008);
  // 2000 in at $4, 500 out at $20, 1000 cache reads at $0.20
  assert.equal(exchanges[1].data.costUsd, 0.0182);
  assert.ok(exchanges[0].data.request.body, "request body recorded");
  assert.ok(exchanges[0].data.response.body, "response body recorded");

  const toolCall = record.events.find((e) => e.type === "tool.call")!;
  assert.equal(toolCall.data.name, "read_file");
  assert.equal(toolCall.data.outcome, "ok");

  // The file content reached the model as a tool result.
  const second = endpoint.requests[1];
  const toolResult = second.messages.at(-1)!.content.find((b) => b.type === "tool_result");
  assert.ok(toolResult && toolResult.type === "tool_result");
  assert.match(toolResult.content, /SELECT \* FROM Users/);

  const finished = record.events.find((e) => e.type === "probe.finished")!;
  assert.equal(finished.data.outcome, "findings");
  assert.equal(finished.data.probeId, "P1");

  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].cwe, "CWE-89");
  assert.equal(result.findings[0].probeId, "P1");
  assert.equal(result.findings[0].sliceId, "S1");
  assert.equal(result.spend.costUsd, 0.0262);

  const scanFinished = record.events.at(-1)!;
  assert.equal(scanFinished.data.findings.length, 1);
  assert.equal(scanFinished.data.totals.costUsd, 0.0262);
  assert.equal(scanFinished.data.totals.inputTokens, 3000);
});
