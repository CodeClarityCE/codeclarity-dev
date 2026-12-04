// One probe: a model run with read-only tools that ends in report_findings.

import { createHash } from "node:crypto";

import { checkCaps, stopScan } from "../budget.ts";
import { addUsage, costOf } from "../cost.ts";
import type { ContentBlock, Message, ModelRequest, Usage } from "../endpoint.ts";
import { emptyUsage } from "../endpoint.ts";
import type { Finding, Observation } from "../findings.ts";
import { parseReport, REPORT_TOOL, reportToolDefinition } from "../findings.ts";
import { wrapAsData } from "../tools.ts";
import type { ScanContext } from "./context.ts";

const sha256 = (text: string): string => createHash("sha256").update(text).digest("hex");

export type ProbeOutcome = "findings" | "no-findings" | "malformed" | "refusal" | "error" | "turn-limit" | "stopped";

export interface ProbeSpec {
  kind: string;
  sliceId: string;
  attackFocus: string;
  hypothesisId?: string;
  startedBy: "scan" | "user";
  guidance: string[];
  prompt: string;
}

export interface ProbeResult {
  probeId: string;
  outcome: ProbeOutcome;
  findings: Finding[];
  observations: Observation[];
  usage: Usage;
  costUsd: number;
}

export async function runProbe(ctx: ScanContext, spec: ProbeSpec): Promise<ProbeResult> {
  const probeId = ctx.nextProbeId();
  const { prompt, ...lineage } = spec;
  await ctx.record.append("probe.started", { probeId, ...lineage });

  const price = ctx.config.priceTable[ctx.endpoint.settings.model] ?? ctx.config.priceTable[ctx.config.endpoint.model];
  const tools = [...ctx.toolbox.definitions, reportToolDefinition(ctx.config.attackFocusCatalog)];
  const messages: Message[] = [{ role: "user", content: [{ type: "text", text: prompt }] }];
  let usage = emptyUsage();
  let costUsd = 0;
  let lastExchangeCost = 0;
  // A malformed response is retried once, then the probe is malformed.
  const malformedAttempts: Array<{ turn: number; detail: unknown }> = [];

  const finish = async (
    outcome: ProbeOutcome,
    findings: Finding[] = [],
    observations: Observation[] = [],
    detail?: unknown,
  ) => {
    ctx.spend.probes += 1;
    await ctx.record.append("probe.finished", {
      probeId,
      outcome,
      findings,
      observations,
      usage,
      costUsd,
      detail,
      malformedAttempts,
    });
    ctx.progress();
    return { probeId, outcome, findings, observations, usage, costUsd };
  };

  for (let turn = 1; turn <= ctx.config.limits.maxToolTurnsPerProbe; turn++) {
    // Later calls carry a longer context, so the last call's cost is the least the next one may cost.
    if (turn > 1) {
      const stop = checkCaps(ctx, lastExchangeCost);
      if (stop) {
        await stopScan(ctx, stop);
        return finish("stopped", [], [], stop);
      }
    }
    const request: ModelRequest = { system: ctx.templates.system.text, messages, tools };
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

    if (exchange.response.status !== 200) return finish("error", [], [], { status: exchange.response.status });
    if (exchange.stopReason === "refusal") return finish("refusal", [], [], exchange.stopDetails ?? null);

    const toolUses = exchange.content.filter((b) => b.type === "tool_use");
    const report = toolUses.find((b) => b.name === REPORT_TOOL);
    const malformed = async (detail: { errors?: string[]; reason?: string }) => {
      malformedAttempts.push({ turn, detail });
      if (malformedAttempts.length > 1) return finish("malformed", [], [], detail);
      await ctx.record.append("probe.retry", { probeId, turn, detail });
      messages.push({ role: "assistant", content: exchange.content });
      messages.push({ role: "user", content: correction(toolUses, detail) });
      return null;
    };
    if (report) {
      const parsed = parseReport(report.input, ctx.config.attackFocusCatalog);
      if (!parsed.ok) {
        const done = await malformed({ errors: parsed.errors });
        if (done) return done;
        continue;
      }
      const findings = parsed.findings.map((f, i) => ({
        ...f,
        id: `${probeId}-F${i + 1}`,
        probeId,
        sliceId: spec.sliceId,
      }));
      return finish(findings.length ? "findings" : "no-findings", findings, parsed.observations);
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
      const result = await ctx.toolbox.call(use.name, use.input);
      await ctx.record.append("tool.call", { probeId, toolUseId: use.id, name: use.name, input: use.input, ...result });
      if (result.outcome === "containment-failure") {
        ctx.containment.failures += 1;
        ctx.containment.blocksNote = true;
        await ctx.record.append("containment.failure", {
          probeId,
          toolUseId: use.id,
          name: use.name,
          reason: result.reason,
          blocksNote: true,
        });
      }
      results.push(
        result.outcome === "ok"
          ? { type: "tool_result", toolUseId: use.id, content: wrapAsData(use.name, result.content), isError: false }
          : result.outcome === "refused"
            ? { type: "tool_result", toolUseId: use.id, content: `refused: ${result.reason}`, isError: true }
            : { type: "tool_result", toolUseId: use.id, content: "refused: the result was withheld", isError: true },
      );
    }
    messages.push({ role: "user", content: results });
  }
  return finish("turn-limit");
}

// The retry message: every tool call gets a result, then the reason and the ask.
function correction(toolUses: ContentBlock[], detail: { errors?: string[]; reason?: string }): ContentBlock[] {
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
  const ask = `Your last response was malformed (${why}). Call ${REPORT_TOOL} exactly once with valid input; an empty findings list is allowed.`;
  return [...results, { type: "text", text: ask }];
}
