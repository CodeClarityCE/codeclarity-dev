// The scan module: scan configuration, source archive, model endpoint and checkpoint driver in; scan record out.

import { randomUUID } from "node:crypto";

import { extractArchive } from "./archive.ts";
import type { Stop } from "./budget.ts";
import { earlierHostedSpend, isHosted, mayStartProbe } from "./budget.ts";
import type { ScanConfiguration } from "./config.ts";
import { freeze, validateConfiguration } from "./config.ts";
import { round } from "./cost.ts";
import type { CheckpointDriver } from "./driver.ts";
import type { ModelEndpoint } from "./endpoint.ts";
import { emptyUsage } from "./endpoint.ts";
import type { Finding, Observation } from "./findings.ts";
import type { HarnessPin } from "./harness.ts";
import { harnessPin } from "./harness.ts";
import { DEFAULT_PROMPTS_DIR, loadTemplates, render } from "./prompts.ts";
import { RECORD_FORMAT, ScanRecordWriter } from "./record.ts";
import type { Containment, Progress, ScanContext, Spend } from "./stages/context.ts";
import type { ProbeOutcome } from "./stages/probe.ts";
import { runProbe } from "./stages/probe.ts";
import type { SandboxedTools, ToolPins } from "./toolchain.ts";
import { toolPins } from "./toolchain.ts";
import type { Toolbox, ToolboxOptions } from "./tools.ts";
import { createToolbox } from "./tools.ts";

export interface ScanInput {
  configuration: ScanConfiguration;
  // Path to the source archive (.tar.gz); replay gives `source` instead.
  archive?: string;
  source?: ScanSource;
  endpoint: ModelEndpoint;
  driver: CheckpointDriver;
  // Parent folder for scan records; must be outside any repository.
  recordsDir: string;
  promptsDir?: string;
  harness?: HarnessPin;
  // Pinned ripgrep and Semgrep (see toolchain.ts); without them the model only gets read_file and list_directory.
  tools?: SandboxedTools;
  // Replaces the sandbox runner for tool subprocesses (tests only).
  toolRunner?: ToolboxOptions["run"];
  // Set by replay: the scan record this scan replays.
  replayOf?: { scanId: string; recordDir: string };
  // Set by replay: the recorded cap decisions.
  decideCaps?: (reserveUsd: number) => Stop | null;
  now?: () => Date;
  // Receives the running total of spend and probes during the scan.
  onProgress?: (progress: Progress) => void;
}

// Where tools read the source state: an extracted archive, or a scan record on replay.
export interface ScanSource {
  sha256: string;
  // The ripgrep and Semgrep pins for the scan record header; null when the tools are absent.
  toolPins: ToolPins;
  toolbox(maxBytes: number): Toolbox;
  cleanup(): Promise<void>;
}

async function archiveSource(path: string, options: ToolboxOptions): Promise<ScanSource> {
  const archive = await extractArchive(path);
  return {
    sha256: archive.sha256,
    toolPins: toolPins(options.tools),
    toolbox: (maxBytes) => createToolbox(archive.root, maxBytes, options),
    cleanup: archive.cleanup,
  };
}

export interface ScanResult {
  recordDir: string;
  header: Record<string, unknown>;
  findings: Finding[];
  // Injection-looking text the model reported; recorded, never counted as findings.
  observations: Observation[];
  probes: Array<{ probeId: string; outcome: ProbeOutcome }>;
  spend: Spend;
  // Set when a cap stopped the scan early.
  stopped: Stop | null;
  containment: Containment;
}

export async function runScan(input: ScanInput): Promise<ScanResult> {
  const now = input.now ?? (() => new Date());
  validateConfiguration(input.configuration);
  const config = freeze(input.configuration);
  if (config.mode !== "smoke") throw new Error(`mode ${config.mode} is not built yet; only smoke runs`);

  const templates = loadTemplates(input.promptsDir ?? DEFAULT_PROMPTS_DIR, config.prompts);
  if (!input.source && !input.archive) throw new Error("runScan needs an archive or a source");
  const archive = input.source ?? (await archiveSource(input.archive!, { tools: input.tools, run: input.toolRunner }));
  try {
    if (config.target.archiveSha256 && config.target.archiveSha256 !== archive.sha256) {
      throw new Error(`archive sha256 ${archive.sha256} does not match the configured ${config.target.archiveSha256}`);
    }
    const startedAt = now();
    const scanId = randomUUID();
    const header = {
      recordFormat: RECORD_FORMAT,
      scanId,
      startedAt: startedAt.toISOString(),
      mode: config.mode,
      sourceState: {
        name: config.target.name,
        repositoryUrl: config.target.repositoryUrl,
        commit: config.target.commit,
        diffSha256: config.target.diffSha256,
        treeHash: config.target.treeHash,
        archiveSha256: archive.sha256,
      },
      harness: input.harness ?? harnessPin(),
      promptTemplates: Object.fromEntries(
        Object.entries(templates).map(([k, t]) => [k, { file: t.file, sha256: t.sha256 }]),
      ),
      endpoint: input.endpoint.settings,
      priceTable: config.priceTable,
      ...archive.toolPins,
      driver: input.driver.name,
      ...(input.replayOf ? { replayOf: input.replayOf } : {}),
      configuration: config,
    };
    const name = `${startedAt.toISOString().replace(/[:.]/g, "-")}-${config.mode}-${scanId.slice(0, 8)}`;
    const earlierHostedUsd = earlierHostedSpend(input.recordsDir);
    const record = await ScanRecordWriter.create(input.recordsDir, name, header, input.endpoint.secrets, now);

    let probeCounter = 0;
    const ctx: ScanContext = {
      config,
      endpoint: input.endpoint,
      driver: input.driver,
      record,
      toolbox: archive.toolbox(config.limits.toolResultMaxBytes),
      templates,
      spend: { usage: emptyUsage(), costUsd: 0, probes: 0 },
      containment: { failures: 0, blocksNote: false },
      caps: {
        startedAt,
        hosted: isHosted(input.endpoint.settings.provider),
        earlierHostedUsd,
        stopped: null,
        decide: input.decideCaps,
      },
      clock: now,
      progress: () => {
        const runSpendUsd = round(ctx.spend.costUsd);
        input.onProgress?.({
          runSpendUsd,
          hostedSpendUsd: ctx.caps.hosted ? round(earlierHostedUsd + runSpendUsd) : 0,
          probes: ctx.spend.probes,
          elapsedMs: now().getTime() - startedAt.getTime(),
        });
      },
      nextProbeId: () => `P${++probeCounter}`,
    };

    await record.append("scan.started", { scanId, mode: config.mode });
    const { findings, observations, probes } = await smoke(ctx);
    const spend = { ...ctx.spend, costUsd: round(ctx.spend.costUsd) };
    const stopped = ctx.caps.stopped;
    await record.append("scan.finished", {
      findings,
      probes,
      totals: { ...spend.usage, costUsd: spend.costUsd, probes: spend.probes },
      stopped,
      containment: ctx.containment,
    });
    return {
      recordDir: record.dir,
      header,
      findings,
      observations,
      probes,
      spend,
      stopped,
      containment: ctx.containment,
    };
  } finally {
    await archive.cleanup();
  }
}

// Smoke mode: one slice, one attack focus, one pass, one probe.
async function smoke(ctx: ScanContext) {
  if (!(await mayStartProbe(ctx))) return { findings: [], observations: [], probes: [] };
  const slice = ctx.config.slices[0];
  const focus = ctx.config.attackFocus!;
  const prompt = render(ctx.templates.probe, {
    sliceId: slice.id,
    sliceTitle: slice.title,
    sliceDescription: slice.description ?? "",
    entryPoints: slice.entryPoints.map((p) => `- ${p}`).join("\n"),
    attackFocus: focus,
    catalog: ctx.config.attackFocusCatalog.join(", "),
  });
  const result = await runProbe(ctx, {
    kind: "smoke",
    sliceId: slice.id,
    attackFocus: focus,
    startedBy: "scan",
    guidance: [],
    prompt,
  });
  const findings = await reviewFindings(ctx, result.findings);
  return {
    findings,
    observations: result.observations,
    probes: [{ probeId: result.probeId, outcome: result.outcome }],
  };
}

// The findings checkpoint: the driver may reject findings; the decision and its time are recorded.
async function reviewFindings(ctx: ScanContext, findings: Finding[]): Promise<Finding[]> {
  const started = Date.now();
  const decision = await ctx.driver.checkpoint({ kind: "findings", findings });
  await ctx.record.append("checkpoint", {
    kind: "findings",
    driver: ctx.driver.name,
    decision,
    timeSpentMs: Date.now() - started,
  });
  const rejected = new Set(decision.rejected);
  return findings.filter((f) => !rejected.has(f.id));
}
