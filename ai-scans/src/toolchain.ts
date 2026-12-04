// Pinned ripgrep, Semgrep and Semgrep rules: downloaded once, checksummed, unpacked into a cache outside the repo.

import { execFile } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { cp, mkdir, readdir, readFile, rename, rm, symlink, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { delimiter, join, relative } from "node:path";
import { promisify } from "node:util";

const run = promisify(execFile);

type Arch = "aarch64" | "x86_64";

export const RIPGREP_PIN = {
  version: "16.0.0",
  // Static musl builds, so the sandbox needs no system libraries for ripgrep.
  builds: {
    aarch64: {
      url: "https://github.com/BurntSushi/ripgrep/releases/download/16.0.0/ripgrep-16.0.0-aarch64-unknown-linux-musl.tar.gz",
      sha256: "374f1886be881e8e8683d7107278f7af1b6017fda75eb97de71f5783f42b0110",
    },
    x86_64: {
      url: "https://github.com/BurntSushi/ripgrep/releases/download/16.0.0/ripgrep-16.0.0-x86_64-unknown-linux-musl.tar.gz",
      sha256: "54268ab4643c00a290a29b0086066d64b3f56236dd805ec64629a86f9bd29fd0",
    },
  },
} as const;

// Only semgrep-core is used, run as osemgrep, so neither Python nor pip is needed.
export const SEMGREP_PIN = {
  version: "1.188.0",
  builds: {
    aarch64: {
      url: "https://files.pythonhosted.org/packages/23/4e/53440a11d62a050753c9090cf0be6a0f961a3488c728e57ebd0e86bea479/semgrep-1.188.0-cp310.cp311.cp312.cp313.cp314.py310.py311.py312.py313.py314-none-manylinux_2_34_aarch64.whl",
      sha256: "6ed5b3ab6542d5b6ca29d44e227362160427ab13019c52a03ebfcc8f63c4087d",
    },
    x86_64: {
      url: "https://files.pythonhosted.org/packages/ed/65/715c17c2935bb772091052a06addcf49988391eaebb6bf3375fb4ad41fe7/semgrep-1.188.0-cp310.cp311.cp312.cp313.cp314.py310.py311.py312.py313.py314-none-manylinux_2_34_x86_64.whl",
      sha256: "3f735055464fd2d3737b479d4e965d47e93803c59c872678efce552e84c69d9f",
    },
  },
} as const;

export const SEMGREP_RULES_PIN = {
  repository: "https://github.com/semgrep/semgrep-rules",
  commit: "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2",
  url: "https://codeload.github.com/semgrep/semgrep-rules/tar.gz/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2",
  sha256: "e5a7ec33035fc7707b87385cb99e1228c76b1604efe5439e92891f3005714cc3",
  folders: ["javascript", "typescript"],
} as const;

export interface SandboxedTools {
  bwrap: string;
  ripgrep: { version: string; sha256: string; bin: string };
  semgrep: {
    version: string;
    sha256: string;
    // Folder holding semgrep-core, its osemgrep link and its bundled libs.
    dir: string;
    // Host files semgrep-core needs at start: uname (it runs `uname -s`) and a CA bundle it loads eagerly.
    uname: string;
    caBundle: string;
    rules: {
      repository: string;
      commit: string;
      archiveSha256: string;
      folders: readonly string[];
      dir: string;
      // sha256 over the sorted "sha256  path" lines of every rule file, as sha256sum prints them.
      ruleSetSha256: string;
    };
  };
}

export const DEFAULT_TOOLS_DIR = join(homedir(), ".cache", "ai-scans", "tools");

const sha256 = (data: Buffer | string): string => createHash("sha256").update(data).digest("hex");

function hostArch(): Arch {
  if (process.arch === "arm64") return "aarch64";
  if (process.arch === "x64") return "x86_64";
  throw new Error(`no pinned tool builds for ${process.arch}`);
}

function findOnPath(name: string, extra: string[] = []): string {
  const dirs = [...(process.env.PATH ?? "").split(delimiter), ...extra];
  for (const dir of dirs) if (dir && existsSync(join(dir, name))) return join(dir, name);
  throw new Error(`${name} not found on PATH`);
}

async function download(url: string, expected: string, to: string): Promise<void> {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`download of ${url} failed: HTTP ${res.status}`);
  const bytes = Buffer.from(await res.arrayBuffer());
  const actual = sha256(bytes);
  if (actual !== expected) throw new Error(`checksum mismatch for ${url}: got ${actual}, pinned ${expected}`);
  await writeFile(to, bytes);
}

// Builds a folder in a private temp dir, then renames it into place, so parallel installs never see half a tool.
async function installOnce(final: string, build: (work: string, out: string) => Promise<void>): Promise<void> {
  if (existsSync(join(final, ".complete"))) return;
  const work = `${final}.tmp-${randomUUID()}`;
  const out = join(work, "out");
  await mkdir(out, { recursive: true });
  try {
    await build(work, out);
    await writeFile(join(out, ".complete"), "");
    await rm(final, { recursive: true, force: true }).catch(() => undefined);
    await rename(out, final).catch((err) => {
      if (!existsSync(join(final, ".complete"))) throw err;
    });
  } finally {
    await rm(work, { recursive: true, force: true });
  }
}

async function listFiles(dir: string): Promise<string[]> {
  const entries = await readdir(dir, { withFileTypes: true, recursive: true });
  return entries.filter((e) => e.isFile()).map((e) => join(e.parentPath, e.name));
}

export async function ruleSetSha256(dir: string): Promise<string> {
  const lines: string[] = [];
  for (const file of await listFiles(dir)) {
    if (!/\.ya?ml$/.test(file)) continue;
    lines.push(`${sha256(await readFile(file))}  ${relative(dir, file)}\n`);
  }
  return sha256(lines.sort().join(""));
}

// Installs whatever is missing from the cache and returns where everything is.
export async function ensureTools(
  cacheDir = process.env.AI_SCANS_TOOLS_DIR ?? DEFAULT_TOOLS_DIR,
): Promise<SandboxedTools> {
  const arch = hostArch();
  const bwrap = findOnPath("bwrap", ["/usr/bin"]);
  await mkdir(cacheDir, { recursive: true });

  const rg = RIPGREP_PIN.builds[arch];
  const rgDir = join(cacheDir, `ripgrep-${RIPGREP_PIN.version}-${arch}`);
  await installOnce(rgDir, async (work, out) => {
    const tarball = join(work, "rg.tar.gz");
    await download(rg.url, rg.sha256, tarball);
    await run("tar", ["-xzf", tarball, "-C", work, "--no-same-owner"]);
    const [folder] = (await readdir(work)).filter((n) => n.startsWith("ripgrep-"));
    await cp(join(work, folder, "rg"), join(out, "rg"));
  });

  const sg = SEMGREP_PIN.builds[arch];
  const sgDir = join(cacheDir, `semgrep-${SEMGREP_PIN.version}-${arch}`);
  await installOnce(sgDir, async (work, out) => {
    const wheel = join(work, "semgrep.whl");
    await download(sg.url, sg.sha256, wheel);
    const prefix = `semgrep-${SEMGREP_PIN.version}.data/purelib/semgrep/bin`;
    await run("unzip", ["-q", wheel, `${prefix}/semgrep-core`, `${prefix}/libs/*`, "-d", work]);
    await cp(join(work, prefix), out, { recursive: true });
    await symlink("semgrep-core", join(out, "osemgrep"));
  });

  const rules = SEMGREP_RULES_PIN;
  const rulesDir = join(cacheDir, `semgrep-rules-${rules.commit.slice(0, 12)}`);
  await installOnce(rulesDir, async (work, out) => {
    const tarball = join(work, "rules.tar.gz");
    await download(rules.url, rules.sha256, tarball);
    await run("tar", ["-xzf", tarball, "-C", work, "--no-same-owner"]);
    const [folder] = (await readdir(work)).filter((n) => n.startsWith("semgrep-rules-"));
    for (const sub of rules.folders) {
      for (const file of await listFiles(join(work, folder, sub))) {
        // Rule files only; the .js and .ts files beside them are rule tests.
        if (!/\.ya?ml$/.test(file)) continue;
        const to = join(out, relative(join(work, folder), file));
        await mkdir(join(to, ".."), { recursive: true });
        await cp(file, to);
      }
    }
  });

  return {
    bwrap,
    ripgrep: { version: RIPGREP_PIN.version, sha256: rg.sha256, bin: join(rgDir, "rg") },
    semgrep: {
      version: SEMGREP_PIN.version,
      sha256: sg.sha256,
      dir: sgDir,
      uname: findOnPath("uname", ["/usr/bin", "/bin"]),
      caBundle: "/etc/ssl/certs/ca-certificates.crt",
      rules: {
        repository: rules.repository,
        commit: rules.commit,
        archiveSha256: rules.sha256,
        folders: rules.folders,
        dir: rulesDir,
        ruleSetSha256: await ruleSetSha256(rulesDir),
      },
    },
  };
}

export interface ToolPins {
  ripgrep: { version: string; sha256: string } | null;
  semgrep: Record<string, unknown> | null;
}

// The pins as the scan record header holds them.
export function toolPins(tools: SandboxedTools | undefined): ToolPins {
  if (!tools) return { ripgrep: null, semgrep: null };
  const { dir: _d, uname: _u, caBundle: _c, rules, ...semgrep } = tools.semgrep;
  const { dir: _r, ...rulePins } = rules;
  return {
    ripgrep: { version: tools.ripgrep.version, sha256: tools.ripgrep.sha256 },
    semgrep: { ...semgrep, rules: rulePins, ruleSetSha256: rules.ruleSetSha256 },
  };
}
