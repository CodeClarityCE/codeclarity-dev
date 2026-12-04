// One probe: a model run with read-only tools that ends in report_findings.

import { createHash } from "node:crypto";

import { checkCaps, stopScan } from "../budget.ts";
import { addUsage, costOf } from "../cost.ts";
import type { ContentBlock, Message, ModelRequest, Usage } from "../endpoint.ts";
import { emptyUsage } from "../endpoint.ts";
import type { Finding, Observation } from "../findings.ts";
import type { ReportKey, ReportSpec } from "../reports.ts";
import { findingsReport } from "../reports.ts";
import type { ToolOutcome } from "../tools.ts";
import { wrapAsData } from "../tools.ts";
import { guidanceFor, guidanceSection } from "./checkpoints.ts";
import type { ScanContext } from "./context.ts";

const sha256 = (text: string): string => createHash("sha256").update(text).digest("hex");

// A report with nothing in it but observations has its own outcome, so injection attempts stand out.
export type ProbeOutcome =
  ReportKey | `no-${ReportKey}` | "observations" | "malformed" | "refusal" | "error" | "turn-limit" | "stopped";

export interface ProbeSpec<T = unknown> {
  kind: string;
  sliceId: string | null;
  attackFocus: string | null;
  hypothesisId?: string;
  pass?: number;
  // The finding a verifier probe judges.
  findingId?: string;
  startedBy: "scan" | "user";
  prompt: string;
  // The tool that ends the probe; report_findings when not given.
  report?: ReportSpec<T>;
}

export interface ProbeResult<T = unknown> {
  probeId: string;
  outcome: ProbeOutcome;
  findings: Finding[];
  // What a slices or hypotheses report held.
  items: T[];
  observations: Observation[];
  usage: Usage;
  costUsd: number;
}

export async function runProbe<T = unknown>(ctx: ScanContext, spec: ProbeSpec<T>): Promise<ProbeResult<T>> {
  const probeId = ctx.nextProbeId();
  const { prompt, report: reportSpec, ...lineage } = spec;
  const reporting = (reportSpec ?? findingsReport(ctx.config.attackFocusCatalog)) as ReportSpec<unknown>;
  const reportTool = reporting.definition.name;
  // Guidance attached to the probe's slice, hypothesis or finding goes into its prompt; its ids are recorded.
  const guidance = guidanceFor(ctx, spec);
  await ctx.record.append("probe.started", { probeId, ...lineage, guidance: guidance.map((g) => g.id) });

  const price = ctx.config.priceTable[ctx.endpoint.settings.model] ?? ctx.config.priceTable[ctx.config.endpoint.model];
  const tools = [...ctx.toolbox.definitions, reporting.definition];
  const messages: Message[] = [{ role: "user", content: [{ type: "text", text: prompt + guidanceSection(guidance) }] }];
  let usage = emptyUsage();
  let costUsd = 0;
  let lastExchangeCost = 0;
  // A malformed response is retried once, then the probe is malformed.
  const malformedAttempts: Array<{ turn: number; detail: unknown }> = [];

  const finish = async (
    outcome: ProbeOutcome,
    items: unknown[] = [],
    observations: Observation[] = [],
    detail?: unknown,
  ): Promise<ProbeResult<T>> => {
    ctx.spend.probes += 1;
    ctx.probes.push({ probeId, outcome });
    ctx.observations.push(...observations);
    await ctx.record.append("probe.finished", {
      probeId,
      outcome,
      [reporting.key]: items,
      observations,
      usage,
      costUsd,
      detail,
      malformedAttempts,
    });
    ctx.progress();
    const findings = reporting.key === "findings" ? (items as Finding[]) : [];
    return { probeId, outcome, findings, items: items as T[], observations, usage, costUsd };
  };

  // The retry turn does not count toward the turn limit.
  const { maxToolTurnsPerProbe, maxToolTurnsPerRecon } = ctx.config.limits;
  const kindLimit = spec.kind === "recon" ? (maxToolTurnsPerRecon ?? maxToolTurnsPerProbe) : maxToolTurnsPerProbe;
  const turnLimit = () => kindLimit + malformedAttempts.length;
  // Set once a turn's input reaches the context budget; every later turn is then the last.
  let contextFull = false;
  for (let turn = 1; turn <= turnLimit(); turn++) {
    // Later calls carry a longer context, so the last call's cost is the least the next one may cost.
    if (turn > 1) {
      const stop = checkCaps(ctx, lastExchangeCost);
      if (stop) {
        await stopScan(ctx, stop);
        return finish("stopped", [], [], stop);
      }
    }
    // The model sees its remaining turns; on the last one it can only report.
    const turnsLeft = contextFull ? 1 : turnLimit() - turn + 1;
    messages.at(-1)!.content.push({ type: "text", text: budgetNote(turnsLeft, reportTool) });
    const offered = turnsLeft === 1 ? [reporting.definition] : tools;
    const request: ModelRequest = { system: ctx.templates.system.text, messages, tools: offered };
    // Hashed before sending, so replay can check it builds the same request.
    const requestSha256 = sha256(JSON.stringify(request));
    const exchange = await ctx.endpoint.send(request);
    const exchangeCost = price ? costOf(exchange.usage, price) : 0;
    usage = addUsage(usage, exchange.usage);
    costUsd += exchangeCost;
    ctx.spend.usage = addUsage(ctx.spend.usage, exchange.usage);
    ctx.spend.costUsd += exchangeCost;
    lastExchangeCost = exchangeCost;
    await ctx.record.append("model.exchange", {
      probeId,
      turn,
      requestSha256,
      request: exchange.request,
      response: exchange.response,
      responseId: exchange.responseId,
      servingModel: exchange.servingModel,
      stopReason: exchange.stopReason,
      stopDetails: exchange.stopDetails ?? null,
      // Normalised content, which replay hands back instead of calling the model.
      content: exchange.content,
      usage: exchange.usage,
      latencyMs: exchange.latencyMs,
      served: exchange.served ?? null,
      costUsd: exchangeCost,
    });
    ctx.progress();

    const toolUses = exchange.content.filter((b) => b.type === "tool_use");
    const report = toolUses.find((b) => b.name === reportTool);
    const malformed = async (detail: Correction) => {
      malformedAttempts.push({ turn, detail });
      if (malformedAttempts.length > 1) return finish("malformed", [], [], detail);
      await ctx.record.append("probe.retry", { probeId, turn, detail });
      if (exchange.content.length) messages.push({ role: "assistant", content: exchange.content });
      messages.push({ role: "user", content: correction(toolUses, detail, reportTool) });
      return null;
    };

    // The endpoint could not read the model's response (Ollama's tool call parser), so nothing came back.
    if (exchange.stopReason === "malformed") {
      const reason = (exchange.stopDetails as { reason?: string } | undefined)?.reason ?? "unreadable response";
      const done = await malformed({ reason, unparsed: true });
      if (done) return done;
      continue;
    }
    if (exchange.response.status !== 200) return finish("error", [], [], { status: exchange.response.status });
    if (exchange.stopReason === "refusal") return finish("refusal", [], [], exchange.stopDetails ?? null);

    if (report) {
      const parsed = reporting.parse(report.input);
      if (!parsed.ok) {
        const done = await malformed({ errors: parsed.errors });
        if (done) return done;
        continue;
      }
      const items =
        reporting.key === "findings"
          ? parsed.items.map((f, i) => ({
              ...(f as object),
              id: `${probeId}-F${i + 1}`,
              probeId,
              sliceId: spec.sliceId,
            }))
          : parsed.items;
      const outcome: ProbeOutcome = items.length
        ? reporting.key
        : parsed.observations.length
          ? "observations"
          : `no-${reporting.key}`;
      return finish(outcome, items, parsed.observations);
    }
    // Ending without the report is malformed, never "no finding".
    if (toolUses.length === 0) {
      const done = await malformed({ reason: `ended with ${exchange.stopReason} and no report` });
      if (done) return done;
      continue;
    }

    messages.push({ role: "assistant", content: exchange.content });
    const results: ContentBlock[] = [];
    for (const use of toolUses) {
      const result = await callTool(ctx, { probeId, toolUseId: use.id }, use.name, use.input);
      results.push(
        result.outcome === "ok"
          ? { type: "tool_result", toolUseId: use.id, content: wrapAsData(use.name, result.content), isError: false }
          : result.outcome === "refused"
            ? { type: "tool_result", toolUseId: use.id, content: `refused: ${result.reason}`, isError: true }
            : { type: "tool_result", toolUseId: use.id, content: "refused: the result was withheld", isError: true },
      );
    }
    messages.push({ role: "user", content: results });
    if (turnsLeft === 1) break;
    // Decided from the recorded usage, so replay makes the same call.
    const contextTokens = exchange.usage.inputTokens + exchange.usage.cacheReadTokens + exchange.usage.cacheWriteTokens;
    const { reportAtContextTokens } = ctx.config.limits;
    if (reportAtContextTokens !== undefined && contextTokens >= reportAtContextTokens && turnLimit() - turn > 1) {
      contextFull = true;
      await ctx.record.append("probe.last-turn", {
        probeId,
        turn: turn + 1,
        reason: "context-budget",
        contextTokens,
        reportAtContextTokens,
        turnsLeftByLimit: turnLimit() - turn,
      });
    }
  }
  return finish("turn-limit");
}

// Calls a tool and records it; ids are null when the harness itself calls (Semgrep before triage).
export async function callTool(
  ctx: ScanContext,
  ids: { probeId: string | null; toolUseId: string | null },
  name: string,
  input: unknown,
): Promise<ToolOutcome> {
  const result = await ctx.toolbox.call(name, input);
  await ctx.record.append("tool.call", { ...ids, name, input, ...result });
  if (result.outcome === "containment-failure") {
    ctx.containment.failures += 1;
    ctx.containment.blocksNote = true;
    await ctx.record.append("containment.failure", { ...ids, name, reason: result.reason, blocksNote: true });
  }
  return result;
}

// Told to the model at the end of each turn's request.
function budgetNote(turnsLeft: number, reportTool: string): string {
  if (turnsLeft === 1)
    return `This is your last turn: only ${reportTool} is offered. Call ${reportTool} now with what you have found so far.`;
  return `You have ${turnsLeft} tool turns left, counting this one. On the last one only ${reportTool} is offered.`;
}

// Why a response was malformed; `unparsed` means the endpoint could not read it at all.
interface Correction {
  errors?: string[];
  reason?: string;
  unparsed?: boolean;
}

// The retry message: every tool call gets a result, then the reason and the ask.
function correction(toolUses: ContentBlock[], detail: Correction, reportTool: string): ContentBlock[] {
  const why = detail.errors ? `invalid fields: ${detail.errors.join(", ")}` : (detail.reason ?? "malformed");
  const results: ContentBlock[] = toolUses.flatMap((u) =>
    u.type === "tool_use"
      ? [
          {
            type: "tool_result",
            toolUseId: u.id,
            content: `not run: the response was malformed (${why})`,
            isError: true,
          },
        ]
      : [],
  );
  // An unreadable response may have been a tool call mid-exploration, so the model is not pushed to report.
  const ask = detail.unparsed
    ? `Your last response could not be read (${why}). Send it again with well-formed tool calls.`
    : `Your last response was malformed (${why}). Call ${reportTool} exactly once with valid input; an empty list is allowed.`;
  return [...results, { type: "text", text: ask }];
}
