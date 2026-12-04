import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, writeFileSync } from "node:fs";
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

test("the shipped Qwen smoke configuration matches the Opus one apart from the endpoint", () => {
  const qwen = loadConfiguration(join(import.meta.dirname, "..", "configs", "smoke-juice-shop-qwen.json"));
  const opus = loadConfiguration(SMOKE_CONFIG);
  assert.equal(qwen.endpoint.provider, "ollama");
  assert.equal(qwen.endpoint.model, "qwen4-scan:35b-a3b-nvfp4-128k");
  assert.deepEqual({ ...qwen, endpoint: null }, { ...opus, endpoint: null });
});

test("the shipped companion configurations are valid and differ only in the endpoint", () => {
  const configs = join(import.meta.dirname, "..", "configs");
  const qwen = loadConfiguration(join(configs, "companion-juice-shop-qwen.json"));
  const opus = loadConfiguration(join(configs, "companion-juice-shop-opus.json"));
  assert.equal(opus.mode, "companion");
  assert.equal(opus.endpoint.model, "claude-opus-5-5");
  assert.equal(qwen.endpoint.provider, "ollama");
  assert.deepEqual({ ...qwen, endpoint: null }, { ...opus, endpoint: null });
});

test("scan against Ollama fails before any probe when the host cannot be reached", () => {
  const dir = tempDir();
  const config = loadConfiguration(join(import.meta.dirname, "..", "configs", "smoke-juice-shop-qwen.json"));
  const file = join(dir, "qwen.json");
  writeFileSync(file, JSON.stringify({ ...config, endpoint: { ...config.endpoint, baseUrl: "http://127.0.0.1:9" } }));
  const run = spawnSync(
    process.execPath,
    [CLI, "scan", "--config", file, "--archive", "/nonexistent.tar.gz", "--records-dir", join(dir, "records")],
    { encoding: "utf8" },
  );
  assert.notEqual(run.status, 0);
  assert.match(run.stderr, /error:/);
  assert.equal(existsSync(join(dir, "records")), false);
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
