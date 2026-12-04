import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import type { ScanConfiguration } from "../src/config.ts";
import type { Verifier } from "../src/stages/verifier.ts";
import type { SandboxedTools } from "../src/toolchain.ts";
import { ensureTools } from "../src/toolchain.ts";

export const sha256 = (data: string | Buffer): string => createHash("sha256").update(data).digest("hex");

export function tempDir(prefix = "ai-scans-test-"): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

// Builds a .tar.gz with one top-level folder, like a GitHub commit tarball.
export function makeArchive(files: Record<string, string>, symlinks: Record<string, string> = {}): string {
  const work = tempDir();
  const top = join(work, "project-abc123");
  for (const [path, content] of Object.entries(files)) {
    mkdirSync(dirname(join(top, path)), { recursive: true });
    writeFileSync(join(top, path), content);
  }
  for (const [path, target] of Object.entries(symlinks)) {
    mkdirSync(dirname(join(top, path)), { recursive: true });
    symlinkSync(target, join(top, path));
  }
  const archive = join(work, "project.tar.gz");
  execFileSync("tar", ["-czf", archive, "-C", work, "project-abc123"]);
  return archive;
}

export const LOGIN_TS = [
  "import { sequelize } from '../models'",
  "",
  "export function login(req, res) {",
  "  const email = req.body.email",
  "  return sequelize.query(`SELECT * FROM Users WHERE email = '${email}'`)",
  "}",
  "",
].join("\n");

export function smokeConfig(overrides: Partial<ScanConfiguration> = {}): ScanConfiguration {
  return {
    mode: "smoke",
    target: {
      name: "fixture",
      repositoryUrl: "https://example.test/fixture.git",
      commit: "0123456789abcdef0123456789abcdef01234567",
      diffSha256: null,
      treeHash: null,
    },
    endpoint: {
      provider: "anthropic",
      model: "claude-opus-5-5",
      baseUrl: "https://api.anthropic.com",
      anthropicVersion: "2026-10-21",
      maxTokens: 16000,
      effort: "high",
      thinkingDisplay: "summarized",
      cacheTtl: "1h",
      fallback: "off",
    },
    prompts: {
      system: "system.md",
      probe: "probe.md",
      recon: "recon.md",
      triage: "triage.md",
      verifier: "verifier.md",
      merge: "merge.md",
    },
    attackFocusCatalog: [
      "injection",
      "xss",
      "path-traversal",
      "ssrf",
      "broken-access-control",
      "unsafe-deserialization",
      "open",
    ],
    slices: [
      { id: "S1", title: "Login route", entryPoints: ["routes/login.ts"], description: "POST /rest/user/login" },
    ],
    attackFocus: "injection",
    recon: { sliceCount: 1 },
    iteration: {
      likelihoodThreshold: 0,
      maxHypotheses: 1,
      passMin: 1,
      passMax: 1,
      stopAfterPassesWithNothingNew: 3,
    },
    limits: { maxToolTurnsPerProbe: 10, toolResultMaxBytes: 65536 },
    budget: { runCapUsd: 10, probeReserveUsd: 2, hostedTotalCapUsd: 200 },
    priceTable: {
      "claude-opus-5-5": { inputPerMTok: 4, outputPerMTok: 20, cacheReadPerMTok: 0.2, cacheWritePerMTok: 8 },
    },
    ...overrides,
  };
}

// An unattended scan that runs recon, triage and iteration with the PoC's values.
export function unattendedConfig(overrides: Partial<ScanConfiguration> = {}): ScanConfiguration {
  const { attackFocus: _focus, ...base } = smokeConfig();
  return {
    ...base,
    mode: "unattended",
    slices: [],
    recon: { sliceCount: 8 },
    iteration: {
      likelihoodThreshold: 0.6,
      maxHypotheses: 10,
      passMin: 1,
      passMax: 4,
      stopAfterPassesWithNothingNew: 3,
    },
    budget: { runCapUsd: 100, probeReserveUsd: 1, hostedTotalCapUsd: 200 },
    ...overrides,
  };
}

export interface ReadRecord {
  headerBytes: Buffer;
  header: Record<string, any>;
  lines: string[];
  events: Array<Record<string, any>>;
  raw: string;
}

export function readRecord(dir: string): ReadRecord {
  const headerBytes = readFileSync(join(dir, "scan.json"));
  const eventsText = readFileSync(join(dir, "events.jsonl"), "utf8");
  const lines = eventsText.split("\n").filter((l) => l.length > 0);
  return {
    headerBytes,
    header: JSON.parse(headerBytes.toString("utf8")),
    lines,
    events: lines.map((l) => JSON.parse(l)),
    raw: headerBytes.toString("utf8") + eventsText,
  };
}

export const validFinding = {
  file: "routes/login.ts",
  startLine: 4,
  endLine: 5,
  attackFocus: "injection",
  cwe: "CWE-89",
  owasp: "A05",
  sourceToSink: [
    { file: "routes/login.ts", line: 4, description: "email read from the request body" },
    { file: "routes/login.ts", line: 5, description: "email concatenated into a raw SQL query" },
  ],
  explanation: "The email from the request is interpolated into a SQL string.",
  severity: "critical",
  citations: [{ file: "routes/login.ts", startLine: 5, endLine: 5, quote: "sequelize.query(`SELECT * FROM Users" }],
};

// Installs the pinned tools into the shared cache once; null when that is impossible here.
export async function sandboxedTools(): Promise<SandboxedTools | null> {
  try {
    return await ensureTools();
  } catch (err) {
    process.stderr.write(`sandboxed tools unavailable: ${(err as Error).message}\n`);
    return null;
  }
}

// Runs no probe and refutes every finding, for tests about other stages.
export const refutingVerifier: Verifier = {
  name: "test verifier: refutes all",
  async verdict(_ctx, _hypothesis, finding) {
    return { findingId: finding.id, accepted: false, reason: "test verdict", probeId: null, sourceToSink: [] };
  },
};
