// A fake model that answers each scan stage from a script, and a scan runner around it, shared by the pipeline tests.

import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { unattendedDriver } from "../src/drivers/unattended.ts";
import type { ModelRequest } from "../src/endpoint.ts";
import type { FakeReply } from "../src/endpoints/fake.ts";
import { scriptedEndpoint, toolUse } from "../src/endpoints/fake.ts";
import type { ScanInput } from "../src/scan.ts";
import { runScan } from "../src/scan.ts";
import { LOGIN_TS, makeArchive, readRecord, tempDir, unattendedConfig } from "./helpers.ts";

export type Reply = FakeReply | null;
export interface Stages {
  recon?: () => Reply;
  triage?: (sliceId: string) => Reply;
  // pass counts from 1 for each hypothesis.
  iteration?: (hypothesisId: string, pass: number, attackFocus: string) => Reply;
  // Answers the verifier probe on one finding; without it every finding is refuted.
  verifier?: (findingId: string) => Reply;
  // Answers the merge probe with the finding ids it was offered; without it nothing merges.
  merge?: (findingIds: string[]) => Reply;
}

export const report = (tool: string, input: unknown): FakeReply => ({
  content: [toolUse(tool, input)],
  stopReason: "tool_use",
});
export const slices = (list: unknown[]) => report("report_slices", { slices: list, observations: [] });
export const hypotheses = (list: unknown[]) => report("report_hypotheses", { hypotheses: list, observations: [] });
export const findings = (list: unknown[]) => report("report_findings", { findings: list, observations: [] });
export const merges = (list: Array<{ findingIds: string[]; rootCause: string }>) =>
  report("report_merges", { merges: list, observations: [] });

export const LOGIN_PATH = [
  { file: "routes/login.ts", line: 4, description: "email from the request body" },
  { file: "routes/login.ts", line: 5, description: "email reaches sequelize.query" },
];
export const confirmed = (reason = "the email reaches the raw query unescaped", sourceToSink: unknown[] = LOGIN_PATH) =>
  report("report_verdict", { verdict: "confirmed", reason, sourceToSink, observations: [] });
export const refuted = (reason = "the input is sanitised before the query") =>
  report("report_verdict", { verdict: "refuted", reason, sourceToSink: [], observations: [] });

export const promptOf = (request: ModelRequest) => {
  const block = request.messages[0].content[0];
  return block.type === "text" ? block.text : "";
};

// A fake model that answers by stage: the report tool offered says which stage asks.
export function stagedModel(stages: Stages) {
  return scriptedEndpoint({
    replies: (request) => {
      const tools = request.tools.map((t) => t.name);
      const prompt = promptOf(request);
      let reply: Reply | undefined;
      if (tools.includes("report_slices")) reply = stages.recon?.();
      else if (tools.includes("report_hypotheses")) reply = stages.triage?.(prompt.match(/Slice (S\d+)/)![1]);
      else if (tools.includes("report_verdict")) {
        const id = prompt.match(/Finding (P\d+-F\d+)/)![1];
        reply = stages.verifier ? stages.verifier(id) : refuted();
      } else if (tools.includes("report_merges"))
        reply = (stages.merge ?? (() => merges([])))([...prompt.matchAll(/^- (P\d+-F\d+):/gm)].map((m) => m[1]));
      else {
        const h = prompt.match(/Hypothesis (H\d+)/)![1];
        const pass = Number(prompt.match(/Pass (\d+)/)![1]);
        const focus = prompt.match(/Attack focus: (\S+)/)![1];
        reply = stages.iteration?.(h, pass, focus);
      }
      if (!reply) throw new Error(`no scripted reply for: ${prompt.slice(0, 200)}`);
      return reply;
    },
  });
}

export const ARCHIVE_FILES = { "routes/login.ts": LOGIN_TS, "routes/search.ts": "export const x = 1\n" };

export async function scan(stages: Stages, overrides: Partial<ScanInput> = {}) {
  const endpoint = stagedModel(stages);
  const result = await runScan({
    configuration: unattendedConfig(),
    archive: makeArchive(ARCHIVE_FILES),
    endpoint,
    driver: unattendedDriver(),
    recordsDir: tempDir(),
    ...overrides,
  });
  const record = readRecord(result.recordDir);
  const ofType = (type: string) => record.events.filter((e) => e.type === type).map((e) => e.data);
  return { result, record, ofType, endpoint };
}

export const slice = (title: string, rank: number, entryPoints = ["routes/login.ts"]) => ({
  title,
  entryPoints,
  description: `${title} description`,
  rank,
  reason: `${title} takes request input`,
});

export const LOGIN = {
  id: "S1",
  title: "Login",
  entryPoints: ["routes/login.ts"],
  description: "POST /rest/user/login",
};
export const SEARCH = {
  id: "S2",
  title: "Search",
  entryPoints: ["routes/search.ts"],
  description: "GET /rest/products/search",
};

export const h = (attackFocus: string, likelihood: number) => ({
  attackFocus,
  likelihood,
  reason: `${attackFocus} looks reachable`,
});

// Pinned tools that are never run: the fake runner answers Semgrep with a taint result on the login route.
export function fakeSemgrep() {
  const rules = tempDir();
  mkdirSync(join(rules, "javascript"), { recursive: true });
  writeFileSync(
    join(rules, "javascript", "tainted-sql-string.yaml"),
    "rules:\n  - id: tainted-sql-string\n    mode: taint\n    message: user input in SQL\n  - id: sql-pattern\n    message: raw query\n",
  );
  const tools = {
    bwrap: "/nonexistent/bwrap",
    ripgrep: { version: "0", sha256: "0", bin: "/nonexistent/rg" },
    semgrep: {
      version: "0",
      sha256: "0",
      dir: "/nonexistent",
      uname: "/nonexistent",
      caBundle: "/nonexistent",
      rules: { repository: "x", commit: "0", archiveSha256: "0", folders: [], dir: rules, ruleSetSha256: "0" },
    },
  };
  const result = (check_id: string, cwe: string) => ({
    check_id,
    path: "/src/routes/login.ts",
    start: { line: 5 },
    end: { line: 5 },
    extra: {
      message: "user input reaches a SQL query",
      severity: "ERROR",
      metadata: { cwe: [`${cwe}: SQL Injection`] },
    },
  });
  const toolRunner = async (spec: { argv: string[] }) => ({
    status: 0,
    stdout: JSON.stringify({
      results:
        spec.argv.at(-1) === "/src/routes/login.ts"
          ? [result("tainted-sql-string", "CWE-89"), result("sql-pattern", "CWE-89")]
          : [],
    }),
    stderr: "",
    stdoutCapped: false,
    timedOut: false,
  });
  return { tools, toolRunner };
}
