// Prompt templates: loaded by name, pinned by content hash, filled with {{variables}}.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

export const DEFAULT_PROMPTS_DIR = join(import.meta.dirname, "..", "prompts");

export interface PromptTemplate {
  file: string;
  sha256: string;
  text: string;
}

export function loadTemplates(dir: string, files: Record<string, string>): Record<string, PromptTemplate> {
  const out: Record<string, PromptTemplate> = {};
  for (const [name, file] of Object.entries(files)) {
    const bytes = readFileSync(join(dir, file));
    out[name] = { file, sha256: createHash("sha256").update(bytes).digest("hex"), text: bytes.toString("utf8") };
  }
  return out;
}

// Replaces {{name}}; a variable the template uses but the caller did not give is an error.
export function render(template: PromptTemplate, vars: Record<string, string>): string {
  return template.text.replace(/\{\{(\w+)\}\}/g, (_, name: string) => {
    if (!(name in vars)) throw new Error(`template ${template.file} uses {{${name}}}, which was not given`);
    return vars[name];
  });
}
