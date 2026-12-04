// Interactive terminal driver for companion mode: shows each checkpoint and turns typed commands into a decision.
// It sees only what the scan passes to a checkpoint and reads nothing from disk, so labels cannot reach the screen.

import type { Readable, Writable } from "node:stream";
import { createInterface } from "node:readline";

import type { Checkpoint, CheckpointDecision, CheckpointDriver, GuidanceInput } from "../driver.ts";
import { decisionErrors, passDecision } from "../driver.ts";
import { oneLine } from "../text.ts";

export interface TerminalOptions {
  input: Readable;
  output: Writable;
  // Recorded as the author of guidance typed here.
  author: string;
  attackFocusCatalog: readonly string[];
}

const HELP: Record<Checkpoint["kind"], string[]> = {
  recon: [
    "drop <slice>                         remove a slice",
    "entry <slice> <path>[,<path>...]     replace a slice's entry points",
    "add <title> | <path>[,<path>...] | <description>",
  ],
  triage: [
    "accept <hypothesis>                  iterate it even if weak",
    "reject <hypothesis>                  never iterate it",
    "add <slice> <attack focus> <reason>  add a hypothesis you start",
  ],
  iteration: [
    "continue (or an empty line)          run this pass",
    "stop                                 stop this hypothesis",
    "stop-all                             stop iteration",
    "redirect <slice> <attack focus> <reason>   replace this hypothesis with yours",
  ],
  findings: ["accept <finding>                     count it as found", "reject <finding>                     drop it"],
};
const COMMON = [
  "guide <slice|hypothesis|finding> <id> <text>   guidance for later probes on it",
  "show                                 show the checkpoint again",
  "done (or an empty line)              finish this checkpoint",
];

export function terminalDriver(options: TerminalOptions): CheckpointDriver & { close(): void } {
  // On a real terminal, lines typed while no checkpoint is open are dropped, so a stray Enter cannot pass one.
  const lines = lineReader(options.input, (options.input as { isTTY?: boolean }).isTTY === true);
  const say = (text: string) => options.output.write(`${text}\n`);

  return {
    name: "terminal",
    close: lines.close,
    async checkpoint(cp) {
      show(cp, say);
      say(`Commands: ${commandNames(cp.kind)}, guide, show, help`);
      let draft = passDecision(cp) as any;
      if (draft.kind === "findings") Object.assign(draft, { accepted: [], guidance: [] });
      lines.listen(true);
      try {
        return await ask(cp, draft);
      } finally {
        lines.listen(false);
      }
    },
  };

  async function ask(cp: Checkpoint, draft: any): Promise<CheckpointDecision> {
    for (;;) {
      options.output.write(`${cp.kind}> `);
      const line = await lines.next();
      if (line === null) throw new Error(`the terminal closed at the ${cp.kind} checkpoint`);
      const [cmd = "", ...args] = line.trim().split(/\s+/).filter(Boolean);
      const rest = line.trim().slice(cmd.length).trim();
      // A command the scan could not apply is undone, so the draft always stays valid.
      const before = structuredClone(draft);
      let finished = false;
      try {
        finished = apply(cp, draft, cmd, args, rest, options.author);
      } catch (err) {
        say(`  ${(err as Error).message}`);
        continue;
      }
      const errors = decisionErrors(cp, draft, options.attackFocusCatalog);
      if (errors.length) {
        for (const e of errors) say(`  not applied: ${e}`);
        draft = before;
        continue;
      }
      if (cmd === "help") for (const h of [...HELP[cp.kind], ...COMMON]) say(`  ${h}`);
      if (cmd === "show") show(cp, say);
      if (finished) return draft as CheckpointDecision;
    }
  }
}

const commandNames = (kind: Checkpoint["kind"]) => HELP[kind].map((h) => h.split(" ")[0]).join(", ");

// Applies one command to the draft decision; true when the checkpoint is finished.
function apply(cp: Checkpoint, d: any, cmd: string, args: string[], rest: string, author: string): boolean {
  const need = (n: number, usage: string) => {
    if (args.length < n) throw new Error(`usage: ${usage}`);
  };
  const tail = (n: number) => rest.split(/\s+/).slice(n).join(" ");
  if (cmd === "" || cmd === "done") {
    if (cp.kind === "iteration" && cmd === "done") throw new Error("say continue, stop, stop-all or redirect");
    return true;
  }
  if (cmd === "help" || cmd === "show") return false;
  if (cmd === "guide") {
    need(3, "guide <slice|hypothesis|finding> <id> <text>");
    const kind = args[0] as GuidanceInput["target"]["kind"];
    if (!["slice", "hypothesis", "finding"].includes(kind)) throw new Error("guide takes slice, hypothesis or finding");
    d.guidance.push({ target: { kind, id: args[1] }, text: tail(2), author });
    return false;
  }
  switch (`${cp.kind}:${cmd}`) {
    case "recon:drop":
      need(1, "drop <slice>");
      d.remove.push(args[0]);
      return false;
    case "recon:entry": {
      need(2, "entry <slice> <path>[,<path>...]");
      const slice = cp.kind === "recon" && cp.slices.find((s) => s.id === args[0]);
      if (!slice) throw new Error(`unknown slice ${args[0]}`);
      d.change = d.change.filter((s: { id: string }) => s.id !== slice.id);
      d.change.push({ ...slice, entryPoints: paths(args[1]) });
      return false;
    }
    case "recon:add": {
      const [title = "", entry = "", description = ""] = rest.split("|").map((p) => p.trim());
      if (!title || !entry) throw new Error("usage: add <title> | <path>[,<path>...] | <description>");
      d.add.push({ title, entryPoints: paths(entry), description });
      return false;
    }
    case "triage:accept":
    case "triage:reject":
      need(1, `${cmd} <hypothesis>`);
      d[cmd].push(args[0]);
      return false;
    case "triage:add":
      need(3, "add <slice> <attack focus> <reason>");
      d.add.push({ sliceId: args[0], attackFocus: args[1], reason: tail(2) });
      return false;
    case "iteration:continue":
    case "iteration:stop":
    case "iteration:stop-all":
      d.action = cmd;
      return true;
    case "iteration:redirect":
      need(3, "redirect <slice> <attack focus> <reason>");
      d.action = "redirect";
      d.redirect = { sliceId: args[0], attackFocus: args[1], reason: tail(2) };
      return true;
    case "findings:accept":
      need(1, "accept <finding>");
      d.accepted.push(args[0]);
      return false;
    case "findings:reject":
      need(1, "reject <finding>");
      d.rejected.push(args[0]);
      return false;
  }
  throw new Error(`unknown command ${cmd}; type help`);
}

const paths = (list: string) =>
  list
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);

// Prints a checkpoint. Everything that came from the model or the scanned code goes through oneLine.
function show(cp: Checkpoint, say: (text: string) => void): void {
  const out = (text: string) => say(oneLine(text));
  const slices = (list: Array<{ id: string; title: string; entryPoints: string[]; description?: string }>) => {
    for (const s of list) out(`  ${s.id} ${s.title} [${s.entryPoints.join(", ")}] ${s.description ?? ""}`);
  };
  switch (cp.kind) {
    case "recon":
      out(`== Recon checkpoint: ${cp.slices.length} slices`);
      slices(cp.slices);
      return;
    case "triage":
      out(`== Triage checkpoint: ${cp.hypotheses.length} hypotheses on ${cp.slices.length} slices`);
      slices(cp.slices);
      for (const h of cp.hypotheses)
        out(`  ${h.id} on ${h.sliceId} ${h.attackFocus} likelihood ${h.likelihood ?? "-"}: ${h.reason}`);
      return;
    case "iteration": {
      const h = cp.hypothesis;
      out(`== Iteration checkpoint: ${h.id} on ${h.sliceId} ${h.attackFocus}, pass ${cp.pass} next`);
      out(`  ${h.reason}`);
      for (const f of cp.findings)
        out(`  found ${f.id} ${f.cwe} ${f.file}:${f.startLine}-${f.endLine} ${f.explanation}`);
      if (cp.queued.length)
        out(`  queued: ${cp.queued.map((q) => `${q.id} ${q.attackFocus} on ${q.sliceId}`).join(", ")}`);
      return;
    }
    case "findings":
      out(`== Findings checkpoint: ${cp.findings.length} findings after the verifier`);
      for (const f of cp.findings) {
        const verdict = f.verdict.accepted ? "verifier accepted" : "verifier did not accept";
        const flags = f.citationFlags.length ? `, citation flags ${f.citationFlags.map((c) => c.flag).join(" ")}` : "";
        out(
          `  ${f.id} ${f.severity} ${f.cwe} ${f.file}:${f.startLine}-${f.endLine} [${verdict}${flags}] ${f.explanation}`,
        );
        out(`    verifier: ${f.verdict.reason}`);
      }
      return;
  }
}

// Lines from the input, one at a time; null once the input has ended.
function lineReader(input: Readable, dropTypeAhead: boolean) {
  const rl = createInterface({ input, terminal: false });
  const queued: string[] = [];
  const waiting: Array<(line: string | null) => void> = [];
  let ended = false;
  let listening = false;
  rl.on("line", (line) => {
    const w = waiting.shift();
    if (w) w(line);
    else if (listening || !dropTypeAhead) queued.push(line);
  });
  rl.on("close", () => {
    ended = true;
    for (const w of waiting.splice(0)) w(null);
  });
  return {
    close: () => rl.close(),
    listen(on: boolean) {
      listening = on;
      if (dropTypeAhead) queued.length = 0;
    },
    next(): Promise<string | null> {
      if (queued.length) return Promise.resolve(queued.shift()!);
      if (ended) return Promise.resolve(null);
      return new Promise((resolve) => waiting.push(resolve));
    },
  };
}
