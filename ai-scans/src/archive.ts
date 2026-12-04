// Source archive: a .tar.gz of the source state, hashed, then extracted to a temp folder.

import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, readdir, readFile, realpath, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";

const run = promisify(execFile);

export interface ExtractedArchive {
  sha256: string;
  // Real path of the project root inside the extraction folder.
  root: string;
  cleanup(): Promise<void>;
}

export async function extractArchive(archivePath: string): Promise<ExtractedArchive> {
  const sha256 = createHash("sha256")
    .update(await readFile(archivePath))
    .digest("hex");
  const dir = await mkdtemp(join(tmpdir(), "ai-scan-src-"));
  // GNU tar strips leading slashes and refuses ".." members by default.
  await run("tar", ["-xzf", archivePath, "-C", dir, "--no-same-owner", "--no-same-permissions"]);
  // A single top-level folder (as in GitHub tarballs) becomes the root.
  const entries = await readdir(dir, { withFileTypes: true });
  const root = entries.length === 1 && entries[0].isDirectory() ? join(dir, entries[0].name) : dir;
  return {
    sha256,
    root: await realpath(root),
    cleanup: () => rm(dir, { recursive: true, force: true }),
  };
}
