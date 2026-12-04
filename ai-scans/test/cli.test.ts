import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { test } from "node:test";

import { loadConfiguration } from "../src/config.ts";
import { tempDir } from "./helpers.ts";

const CLI = join(import.meta.dirname, "..", "src", "cli.ts");
const SMOKE_CONFIG = join(import.meta.dirname, "..", "configs", "smoke-juice-shop-opus.json");

test("the shipped Juice Shop smoke configuration is valid", () => {
  const config = loadConfiguration(SMOKE_CONFIG);
  assert.equal(config.mode, "smoke");
  assert.equal(config.endpoint.model, "claude-opus-5-5");
  assert.match(config.target.archiveSha256!, /^[0-9a-f]{64}$/);
});

test("scan refuses to start against Anthropic without ANTHROPIC_API_KEY, before touching anything", () => {
  const records = tempDir();
  const env = { ...process.env };
  delete env.ANTHROPIC_API_KEY;
  const run = spawnSync(
    process.execPath,
    [CLI, "scan", "--config", SMOKE_CONFIG, "--archive", "/nonexistent.tar.gz", "--records-dir", records],
    { env, encoding: "utf8" },
  );
  assert.notEqual(run.status, 0);
  assert.match(run.stderr, /ANTHROPIC_API_KEY/);
});

test("an unknown command prints usage and fails", () => {
  const run = spawnSync(process.execPath, [CLI, "nope"], { encoding: "utf8" });
  assert.notEqual(run.status, 0);
  assert.match(run.stderr, /usage/i);
});
