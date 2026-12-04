#!/usr/bin/env node
// Command-line entry: one subcommand per harness task (scan, replay, score, probe-memory and setup); see USAGE.

import { createHash } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { parseArgs } from "node:util";

import type { EndpointConfig } from "./config.ts";
import { loadConfiguration } from "./config.ts";
import { terminalDriver } from "./drivers/terminal.ts";
import { unattendedDriver } from "./drivers/unattended.ts";
import type { ModelEndpoint } from "./endpoint.ts";
import { lineage } from "./lineage.ts";
import { probeMemory, readCandidates } from "./memorisation.ts";
import { PROVIDERS } from "./providers.ts";
import { readScanRecord } from "./record.ts";
import { replayScan } from "./replay.ts";
import { createModelTag, ollamaEndpoint } from "./endpoints/ollama.ts";
import { runScan } from "./scan.ts";
import { score } from "./score.ts";
import { formatScore } from "./score-format.ts";
import { findingLine, formatScanSummary } from "./summary.ts";
import { oneLine, plain } from "./text.ts";
import { ensureTools } from "./toolchain.ts";

const USAGE = `usage:
  node src/cli.ts scan --config <file.json> --archive <source.tar.gz> [--records-dir <dir>] [--author <name>]
  node src/cli.ts replay --record <scan record dir> [--records-dir <dir>]
  node src/cli.ts verify --record <scan record dir>
  node src/cli.ts lineage --record <scan record dir> --finding <id>
  node src/cli.ts slices --record <scan record dir>
  node src/cli.ts score --labels <labels.json> --adjudication <adjudication.json> --record <dir> [--record <dir> ...] [--json]
  node src/cli.ts probe-memory --config <file.json> --candidates <file.txt> [--records-dir <dir>]
  node src/cli.ts fetch-archive --repo <owner/name> --commit <sha> [--out <dir>]
  node src/cli.ts create-model --config <ollama-config.json>
  node src/cli.ts setup-tools

setup-tools installs the pinned ripgrep, Semgrep and Semgrep rules into $AI_SCANS_TOOLS_DIR,
else ~/.cache/ai-scans/tools (scan does the same before it starts).
Scan records go to --records-dir, else $AI_SCANS_RECORDS_DIR, else ~/ai-scans-records.
The Anthropic endpoint reads its key from ANTHROPIC_API_KEY.
A companion-mode configuration asks you at each checkpoint in this terminal; --author names you on guidance.
An Ollama scan needs the custom model tag from create-model, which sets the context size.
probe-memory asks the configured model, without tools, what it knows of the project's vulnerabilities
(one candidate per line); its record goes where scan records go. It flags, it never filters.`;

// Records what the model remembers of the project, for the labels' memorisation entry.
async function probeMemoryCommand(args: string[]): Promise<void> {
  const { values } = parseArgs({
    args,
    options: { config: { type: "string" }, candidates: { type: "string" }, "records-dir": { type: "string" } },
  });
  if (!values.config || !values.candidates) throw new UsageError("probe-memory needs --config and --candidates");
  const configuration = loadConfiguration(values.config);
  const result = await probeMemory({
    configuration,
    candidates: readCandidates(values.candidates),
    endpoint: await endpointFor(configuration.endpoint),
    recordsDir: values["records-dir"] ?? defaultRecordsDir(),
  });
  const out = [
    `memorisation record: ${result.recordDir}`,
    ...result.answers.map((a) => `${a.candidate ?? "(open question)"}: ${a.text}`),
  ];
  process.stdout.write(out.map(oneLine).join("\n") + "\n");
}

async function scan(args: string[]): Promise<void> {
  const { values } = parseArgs({
    args,
    options: {
      config: { type: "string" },
      archive: { type: "string" },
      "records-dir": { type: "string" },
      author: { type: "string", default: "map owner" },
    },
  });
  if (!values.config || !values.archive) throw new UsageError("scan needs --config and --archive");
  const configuration = loadConfiguration(values.config);
  const recordsDir = values["records-dir"] ?? defaultRecordsDir();

  const endpoint = await endpointFor(configuration.endpoint);
  // Companion mode is steered from this terminal; every other mode runs unattended.
  const terminal =
    configuration.mode === "companion"
      ? terminalDriver({
          input: process.stdin,
          output: process.stdout,
          author: values.author!,
          attackFocusCatalog: configuration.attackFocusCatalog,
        })
      : null;

  const result = await runScan({
    configuration,
    archive: values.archive,
    endpoint,
    driver: terminal ?? unattendedDriver(),
    recordsDir,
    tools: await ensureTools(),
    onProgress: (p) =>
      process.stderr.write(
        `spend $${p.runSpendUsd.toFixed(4)} (hosted total $${p.hostedSpendUsd.toFixed(4)}), probes ${p.probes}, ${Math.round(p.elapsedMs / 1000)}s\n`,
      ),
  });
  terminal?.close();
  // Model text can carry escape sequences from the scanned code; the summary prints it plain.
  process.stdout.write(formatScanSummary(result));
  if (result.probes.some((p) => p.outcome === "error")) {
    throw new Error("a probe failed at the endpoint; its response is in the scan record");
  }
}

const defaultRecordsDir = () => process.env.AI_SCANS_RECORDS_DIR ?? join(homedir(), "ai-scans-records");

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
  process.stdout.write(out.map(oneLine).join("\n") + "\n");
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
  process.stdout.write(out.map(oneLine).join("\n") + "\n");
}

// Prints the slices a scan kept as JSON, ready to be the `slices` of another scan configuration.
async function showSlices(args: string[]): Promise<void> {
  const { values } = parseArgs({ args, options: { record: { type: "string" } } });
  if (!values.record) throw new UsageError("slices needs --record");
  const { events } = readScanRecord(values.record);
  const kept = events
    .filter((e) => e.type === "recon.slice" && (e.data as { kept?: boolean }).kept)
    .map((e) => {
      const d = e.data as { sliceId: string; title: string; entryPoints: string[]; description: string };
      return { id: d.sliceId, title: d.title, entryPoints: d.entryPoints, description: d.description };
    });
  process.stdout.write(`${JSON.stringify(kept, null, 2)}\n`);
}

// Scores scan records against the sealed labels and the adjudication file; the only command that reads the labels.
async function scoreCommand(args: string[]): Promise<void> {
  const { values } = parseArgs({
    args,
    options: {
      labels: { type: "string" },
      adjudication: { type: "string" },
      record: { type: "string", multiple: true },
      json: { type: "boolean" },
    },
  });
  if (!values.labels || !values.adjudication || !values.record?.length)
    throw new UsageError("score needs --labels, --adjudication and at least one --record");
  const report = score({ records: values.record, labels: values.labels, adjudication: values.adjudication });
  process.stdout.write(values.json ? `${JSON.stringify(report, null, 2)}\n` : plain(formatScore(report)));
}

const endpointFor = (config: EndpointConfig): Promise<ModelEndpoint> => PROVIDERS[config.provider].connect(config);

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

async function setupTools(): Promise<void> {
  const tools = await ensureTools();
  process.stdout.write(
    [
      `bwrap: ${tools.bwrap}`,
      `ripgrep ${tools.ripgrep.version}: ${tools.ripgrep.bin}`,
      `semgrep ${tools.semgrep.version}: ${tools.semgrep.dir}`,
      `semgrep rules ${tools.semgrep.rules.commit} (${tools.semgrep.rules.folders.join(", ")}): ${tools.semgrep.rules.dir}`,
      `rule set sha256: ${tools.semgrep.rules.ruleSetSha256}`,
    ].join("\n") + "\n",
  );
}

const commands: Record<string, (args: string[]) => Promise<void>> = {
  scan,
  replay,
  verify,
  lineage: showLineage,
  slices: showSlices,
  score: scoreCommand,
  "probe-memory": probeMemoryCommand,
  "fetch-archive": fetchArchive,
  "create-model": createModel,
  "setup-tools": setupTools,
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
