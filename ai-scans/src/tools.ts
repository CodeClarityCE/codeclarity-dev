// In-process read-only tools. Every path must resolve, symlinks included, inside the archive root.

import { readdir, readFile, realpath, stat } from "node:fs/promises";
import { relative, resolve, sep } from "node:path";

import type { ToolDefinition } from "./endpoint.ts";

export type ToolOutcome =
  { outcome: "ok"; content: string; truncated: boolean } | { outcome: "refused"; reason: string };

export interface Toolbox {
  definitions: ToolDefinition[];
  call(name: string, input: unknown): Promise<ToolOutcome>;
}

class Refusal extends Error {}

const isInside = (root: string, path: string): boolean => path === root || path.startsWith(root + sep);

export function createToolbox(root: string, maxBytes: number): Toolbox {
  // Resolves a model-supplied path or throws a Refusal naming why.
  async function confine(path: unknown): Promise<string> {
    if (typeof path !== "string" || path.length === 0) throw new Refusal("path must be a non-empty string");
    if (path.includes("\0")) throw new Refusal("path contains a NUL byte");
    const lexical = resolve(root, path);
    if (!isInside(root, lexical)) throw new Refusal("path leaves the archive");
    let real: string;
    try {
      real = await realpath(lexical);
    } catch {
      throw new Refusal("no such file or directory");
    }
    if (!isInside(root, real)) throw new Refusal("path resolves outside the archive through a symlink");
    return real;
  }

  const cap = (text: string): { content: string; truncated: boolean } => {
    const bytes = Buffer.from(text, "utf8");
    if (bytes.length <= maxBytes) return { content: text, truncated: false };
    return {
      content: bytes.subarray(0, maxBytes).toString("utf8") + `\n[truncated at ${maxBytes} bytes]`,
      truncated: true,
    };
  };

  async function readFileTool(input: Record<string, unknown>): Promise<string> {
    const real = await confine(input.path);
    if (!(await stat(real)).isFile()) throw new Refusal("not a regular file");
    const lines = (await readFile(real, "utf8")).split("\n");
    const start = Math.max(1, Number(input.startLine ?? 1) || 1);
    const end = Math.min(lines.length, Number(input.endLine ?? lines.length) || lines.length);
    const body = lines
      .slice(start - 1, end)
      .map((line, i) => `${String(start + i).padStart(5)}| ${line}`)
      .join("\n");
    return `${relative(root, real)} (lines ${start}-${end} of ${lines.length})\n${body}`;
  }

  async function listDirectoryTool(input: Record<string, unknown>): Promise<string> {
    const real = await confine(input.path ?? ".");
    if (!(await stat(real)).isDirectory()) throw new Refusal("not a directory");
    const entries = await readdir(real, { withFileTypes: true });
    // Symlinks are listed, never followed: a trailing @ marks them.
    const names = entries
      .map((e) => (e.isSymbolicLink() ? `${e.name}@` : e.isDirectory() ? `${e.name}/` : e.name))
      .sort();
    return `${relative(root, real) || "."}\n${names.join("\n")}`;
  }

  const handlers: Record<string, (input: Record<string, unknown>) => Promise<string>> = {
    read_file: readFileTool,
    list_directory: listDirectoryTool,
  };

  return {
    definitions: [
      {
        name: "read_file",
        description:
          "Read a text file from the project, with line numbers. Paths are relative to the project root. Optional startLine and endLine (1-based, inclusive).",
        inputSchema: {
          type: "object",
          properties: { path: { type: "string" }, startLine: { type: "integer" }, endLine: { type: "integer" } },
          required: ["path"],
          additionalProperties: false,
        },
      },
      {
        name: "list_directory",
        description:
          "List a directory in the project. Folders end with /, symlinks with @. Paths are relative to the project root.",
        inputSchema: {
          type: "object",
          properties: { path: { type: "string" } },
          required: ["path"],
          additionalProperties: false,
        },
      },
    ],
    async call(name, input) {
      const handler = handlers[name];
      if (!handler) return { outcome: "refused", reason: `unknown tool ${name}` };
      if (!input || typeof input !== "object") return { outcome: "refused", reason: "input must be an object" };
      try {
        return { outcome: "ok", ...cap(await handler(input as Record<string, unknown>)) };
      } catch (err) {
        if (err instanceof Refusal) return { outcome: "refused", reason: err.message };
        return { outcome: "refused", reason: `tool failed: ${(err as Error).message}` };
      }
    },
  };
}
