import { execFileSync } from "node:child_process";
import { join } from "node:path";

const HARNESS_DIR = join(import.meta.dirname, "..");

export interface HarnessPin {
  commit: string;
  // True when the harness folder has uncommitted changes, so the commit alone does not pin it.
  dirty: boolean;
}

export function harnessPin(): HarnessPin {
  const git = (...args: string[]) => execFileSync("git", ["-C", HARNESS_DIR, ...args], { encoding: "utf8" }).trim();
  return { commit: git("rev-parse", "HEAD"), dirty: git("status", "--porcelain", "--", ".").length > 0 };
}
