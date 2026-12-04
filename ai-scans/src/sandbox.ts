// Runs one tool binary in bubblewrap: every namespace unshared (so no network), an empty environment,
// and only the given paths mounted read-only.

import { spawn } from "node:child_process";

export interface SandboxSpec {
  bwrap: string;
  // Host path to sandbox path, mounted read-only.
  mounts: Array<[host: string, inside: string]>;
  symlinks?: Array<[target: string, inside: string]>;
  env?: Record<string, string>;
  cwd: string;
  argv: string[];
  // Output past this is dropped and the process killed.
  maxStdoutBytes: number;
  timeoutMs: number;
}

export interface SandboxResult {
  status: number | null;
  stdout: string;
  stderr: string;
  // Set when stdout passed maxStdoutBytes or the process timed out.
  stdoutCapped: boolean;
  timedOut: boolean;
}

export function bwrapArgs(spec: SandboxSpec): string[] {
  const args = ["--unshare-all", "--clearenv", "--die-with-parent", "--new-session", "--cap-drop", "ALL"];
  for (const [host, inside] of spec.mounts) args.push("--ro-bind", host, inside);
  for (const [target, inside] of spec.symlinks ?? []) args.push("--symlink", target, inside);
  // No --proc: mounting /proc is not permitted here, and the tools do not need it.
  args.push("--dev", "/dev", "--tmpfs", "/tmp", "--setenv", "HOME", "/tmp");
  for (const [k, v] of Object.entries(spec.env ?? {})) args.push("--setenv", k, v);
  args.push("--chdir", spec.cwd, "--", ...spec.argv);
  return args;
}

export function runSandboxed(spec: SandboxSpec): Promise<SandboxResult> {
  return new Promise((resolvePromise) => {
    const child = spawn(spec.bwrap, bwrapArgs(spec), { env: {}, stdio: ["ignore", "pipe", "pipe"] });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    let outBytes = 0;
    let errBytes = 0;
    let stdoutCapped = false;
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
    }, spec.timeoutMs);
    child.stdout.on("data", (chunk: Buffer) => {
      if (stdoutCapped) return;
      const room = spec.maxStdoutBytes - outBytes;
      if (chunk.length > room) {
        out.push(chunk.subarray(0, room));
        outBytes += room;
        stdoutCapped = true;
        child.kill("SIGKILL");
        return;
      }
      out.push(chunk);
      outBytes += chunk.length;
    });
    child.stderr.on("data", (chunk: Buffer) => {
      if (errBytes < 65536) err.push(chunk);
      errBytes += chunk.length;
    });
    const done = (status: number | null, extra = "") => {
      clearTimeout(timer);
      resolvePromise({
        status,
        stdout: Buffer.concat(out).toString("utf8"),
        stderr: Buffer.concat(err).toString("utf8").slice(0, 65536) + extra,
        stdoutCapped,
        timedOut,
      });
    };
    child.on("error", (e) => done(null, `spawn failed: ${e.message}`));
    child.on("close", (code) => done(code));
  });
}
