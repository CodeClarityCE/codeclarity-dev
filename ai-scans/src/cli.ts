#!/usr/bin/env node
// Command-line entry: `scan` runs an AI scan; `replay`, `verify` and `lineage` read a scan record;
// `fetch-archive` caches a pinned source archive.

import { createHash } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { parseArgs } from "node:util";

import type { EndpointConfig } from "./config.ts";
import { loadConfiguration } from "./config.ts";
import { unattendedDriver } from "./drivers/unattended.ts";
import type { ModelEndpoint } from "./endpoint.ts";
import { anthropicEndpoint } from "./endpoints/anthropic.ts";
import type { Finding } from "./findings.ts";
import { lineage } from "./lineage.ts";
import { readScanRecord } from "./record.ts";
import { replayScan } from "./replay.ts";
import { createModelTag, ollamaEndpoint } from "./endpoints/ollama.ts";
import { runScan } from "./scan.ts";
import { plain } from "./text.ts";

const USAGE = `usage:
  node src/cli.ts scan --config <file.json> --archive <source.tar.gz> [--records-dir <dir>]
  node src/cli.ts replay --record <scan record dir> [--records-dir <dir>]
  node src/cli.ts verify --record <scan record dir>
  node src/cli.ts lineage --record <scan record dir> --finding <id>
  node src/cli.ts fetch-archive --repo <owner/name> --commit <sha> [--out <dir>]
  node src/cli.ts create-model --config <ollama-config.json>

Scan records go to --records-dir, else $AI_SCANS_RECORDS_DIR, else ~/ai-scans-records.
The Anthropic endpoint reads its key from ANTHROPIC_API_KEY.
An Ollama scan needs the custom model tag from create-model, which sets the context size.`;

async function scan(args: string[]): Promise<void> {
  const { values } = parseArgs({
    args,
    options: { config: { type: "string" }, archive: { type: "string" }, "records-dir": { type: "string" } },
  });
  if (!values.config || !values.archive) throw new UsageError("scan needs --config and --archive");
  const configuration = loadConfiguration(values.config);
  const recordsDir = values["records-dir"] ?? defaultRecordsDir();

  const endpoint = await endpointFor(configuration.endpoint);

  const result = await runScan({
    configuration,
    archive: values.archive,
    endpoint,
    driver: unattendedDriver(),
    recordsDir,
    onProgress: (p) =>
      process.stderr.write(
        `spend $${p.runSpendUsd.toFixed(4)} (hosted total $${p.hostedSpendUsd.toFixed(4)}), probes ${p.probes}, ${Math.round(p.elapsedMs / 1000)}s\n`,
      ),
  });
  const out = [
    `scan record: ${result.recordDir}`,
    `probes: ${result.probes.map((p) => `${p.probeId} ${p.outcome}`).join(", ")}`,
    `tokens: in ${result.spend.usage.inputTokens}, out ${result.spend.usage.outputTokens}, cache read ${result.spend.usage.cacheReadTokens}, cache write ${result.spend.usage.cacheWriteTokens}`,
    `cost: $${result.spend.costUsd.toFixed(4)}`,
    ...(result.stopped ? [`stopped early: ${result.stopped.reason}`] : []),
    `findings: ${result.findings.length}`,
    ...result.findings.map(findingLine),
  ];
  // Model text can carry escape sequences from the scanned code; print it plain.
  process.stdout.write(out.map(plain).join("\n") + "\n");
  if (result.probes.some((p) => p.outcome === "error")) {
    throw new Error("a probe failed at the endpoint; its response is in the scan record");
  }
}

const defaultRecordsDir = () => process.env.AI_SCANS_RECORDS_DIR ?? join(homedir(), "ai-scans-records");

const findingLine = (f: Finding) =>
  `  ${f.id} ${f.severity} ${f.cwe} ${f.file}:${f.startLine}-${f.endLine} ${f.explanation}`;

async function replay(args: string[]): Promise<void> {
  const { values } = parseArgs({ args, options: { record: { type: "string" }, "records-dir": { type: "string" } } });
  if (!values.record) throw new UsageError("replay needs --record");
  const result = await replayScan({
    recordDir: values.record,
    recordsDir: values["records-dir"] ?? defaultRecordsDir(),
  });
  const out = [
    `replay matches: ${result.findings.length} findings, probes ${result.probes.map((p) => `${p.probeId} ${p.outcome}`).join(", ")}`,
    `replay record: ${result.recordDir}`,
    ...result.findings.map(findingLine),
  ];
  process.stdout.write(out.map(plain).join("\n") + "\n");
}

async function verify(args: string[]): Promise<void> {
  const { values } = parseArgs({ args, options: { record: { type: "string" } } });
  if (!values.record) throw new UsageError("verify needs --record");
  const { events } = readScanRecord(values.record);
  process.stdout.write(`hash chain intact: scan.json and ${events.length} events\n`);
}

async function showLineage(args: string[]): Promise<void> {
  const { values } = parseArgs({ args, options: { record: { type: "string" }, finding: { type: "string" } } });
  if (!values.record || !values.finding) throw new UsageError("lineage needs --record and --finding");
  const steps = lineage(values.record, values.finding);
  const out = steps.map((s) => `${s.seq === null ? "  -" : String(s.seq).padStart(3)} ${s.type}: ${s.summary}`);
  process.stdout.write(out.map(plain).join("\n") + "\n");
}

async function endpointFor(config: EndpointConfig): Promise<ModelEndpoint> {
  if (config.provider === "ollama") return ollamaEndpoint(config);
  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey) throw new Error("ANTHROPIC_API_KEY is not set; the Anthropic endpoint needs it");
  return anthropicEndpoint(config, { apiKey });
}

// Creates the Ollama tag that pins the context size and sampling named in the configuration.
async function createModel(args: string[]): Promise<void> {
  const { values } = parseArgs({ args, options: { config: { type: "string" } } });
  if (!values.config) throw new UsageError("create-model needs --config");
  const { endpoint } = loadConfiguration(values.config);
  if (endpoint.provider !== "ollama") throw new UsageError("create-model needs an Ollama endpoint configuration");
  await createModelTag(endpoint);
  const checked = await ollamaEndpoint(endpoint);
  process.stdout.write(`${JSON.stringify(checked.settings, null, 2)}\n`);
}

async function fetchArchive(args: string[]): Promise<void> {
  const { values } = parseArgs({
    args,
    options: { repo: { type: "string" }, commit: { type: "string" }, out: { type: "string" } },
  });
  if (
    !values.repo ||
    !values.commit ||
    !/^[0-9a-f]{40}$/.test(values.commit) ||
    !/^[\w.-]+\/[\w.-]+$/.test(values.repo)
  ) {
    throw new UsageError("fetch-archive needs --repo owner/name and a full 40-character --commit");
  }
  const outDir = values.out ?? join(homedir(), ".cache", "ai-scans", "archives");
  const res = await fetch(`https://codeload.github.com/${values.repo}/tar.gz/${values.commit}`);
  if (!res.ok) throw new Error(`download failed: HTTP ${res.status}`);
  const bytes = Buffer.from(await res.arrayBuffer());
  await mkdir(outDir, { recursive: true });
  const file = join(outDir, `${values.repo.replace("/", "_")}-${values.commit}.tar.gz`);
  await writeFile(file, bytes);
  process.stdout.write(`${file}\nsha256 ${createHash("sha256").update(bytes).digest("hex")}\n`);
}

class UsageError extends Error {}

const commands: Record<string, (args: string[]) => Promise<void>> = {
  scan,
  replay,
  verify,
  lineage: showLineage,
  "fetch-archive": fetchArchive,
  "create-model": createModel,
};

const [command, ...rest] = process.argv.slice(2);
const handler = commands[command ?? ""];
if (!handler) {
  process.stderr.write(USAGE + "\n");
  process.exit(2);
}
try {
  await handler(rest);
} catch (err) {
  process.stderr.write(`error: ${plain((err as Error).message)}\n`);
  if (err instanceof UsageError) process.stderr.write(USAGE + "\n");
  process.exit(1);
}
