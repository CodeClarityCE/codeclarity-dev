#!/usr/bin/env node
// Command-line entry: `scan` runs an AI scan; `fetch-archive` caches a pinned source archive.

import { createHash } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { parseArgs } from "node:util";

import { loadConfiguration } from "./config.ts";
import { unattendedDriver } from "./drivers/unattended.ts";
import { anthropicEndpoint } from "./endpoints/anthropic.ts";
import { runScan } from "./scan.ts";
import { formatScanSummary } from "./summary.ts";
import { ensureTools } from "./toolchain.ts";
import { plain } from "./text.ts";

const USAGE = `usage:
  node src/cli.ts scan --config <file.json> --archive <source.tar.gz> [--records-dir <dir>]
  node src/cli.ts setup-tools
  node src/cli.ts fetch-archive --repo <owner/name> --commit <sha> [--out <dir>]

setup-tools installs the pinned ripgrep, Semgrep and Semgrep rules into $AI_SCANS_TOOLS_DIR,
else ~/.cache/ai-scans/tools (scan does the same before it starts).
Scan records go to --records-dir, else $AI_SCANS_RECORDS_DIR, else ~/ai-scans-records.
The Anthropic endpoint reads its key from ANTHROPIC_API_KEY.`;

async function scan(args: string[]): Promise<void> {
  const { values } = parseArgs({
    args,
    options: { config: { type: "string" }, archive: { type: "string" }, "records-dir": { type: "string" } },
  });
  if (!values.config || !values.archive) throw new UsageError("scan needs --config and --archive");
  const configuration = loadConfiguration(values.config);
  const recordsDir = values["records-dir"] ?? process.env.AI_SCANS_RECORDS_DIR ?? join(homedir(), "ai-scans-records");

  if (configuration.endpoint.provider !== "anthropic")
    throw new Error(`no adapter for ${configuration.endpoint.provider} yet`);
  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey) throw new Error("ANTHROPIC_API_KEY is not set; the Anthropic endpoint needs it");
  const endpoint = anthropicEndpoint(configuration.endpoint, { apiKey });

  const result = await runScan({
    configuration,
    archive: values.archive,
    endpoint,
    driver: unattendedDriver(),
    tools: await ensureTools(),
    recordsDir,
  });
  // Model text can carry escape sequences from the scanned code; the summary prints it plain.
  process.stdout.write(formatScanSummary(result));
  if (result.probes.some((p) => p.outcome === "error")) {
    throw new Error("a probe failed at the endpoint; its response is in the scan record");
  }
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
  "fetch-archive": fetchArchive,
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
