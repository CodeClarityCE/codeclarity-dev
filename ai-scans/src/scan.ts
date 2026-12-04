// The scan module: scan configuration, source archive, model endpoint and checkpoint driver in; scan record out.

import { randomUUID } from "node:crypto";

import { extractArchive } from "./archive.ts";
import type { Stop } from "./budget.ts";
import { earlierHostedSpend } from "./budget.ts";
import type { ScanConfiguration } from "./config.ts";
import { freeze, validateConfiguration } from "./config.ts";
import { round } from "./cost.ts";
import type { CheckpointDriver } from "./driver.ts";
import type { ModelEndpoint } from "./endpoint.ts";
import { emptyUsage } from "./endpoint.ts";
import type { CheckedFinding, Observation } from "./findings.ts";
import type { HarnessPin } from "./harness.ts";
import { harnessPin } from "./harness.ts";
import { isHosted } from "./providers.ts";
import { DEFAULT_PROMPTS_DIR, loadTemplates } from "./prompts.ts";
import { RECORD_FORMAT, ScanRecordWriter } from "./record.ts";
import type { Containment, Progress, ScanContext, Spend } from "./stages/context.ts";
import type { ProbeOutcome } from "./stages/probe.ts";
import type { Hypothesis } from "./stages/iteration.ts";
import type { TriageSteer } from "./stages/iteration.ts";
import { iterate, selectHypotheses } from "./stages/iteration.ts";
import { recon } from "./stages/recon.ts";
import { recordHypothesis, triage } from "./stages/triage.ts";
import { checkCitations } from "./stages/citations.ts";
import { checkpoint, reconCheckpoint, triageCheckpoint } from "./stages/checkpoints.ts";
import { merge } from "./stages/merge.ts";
import type { Verifier } from "./stages/verifier.ts";
import { modelVerifier, verify } from "./stages/verifier.ts";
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
  // Judges each finding; the scan's model in a fresh probe when not given. Replay of a test verifier gives the recorded verdicts.
  verifier?: Verifier;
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
  // Merged, citation-checked and verified; only those with verdict.accepted count as found.
  findings: CheckedFinding[];
  // Injection-looking text the model reported; recorded, never counted as findings.
  observations: Observation[];
  probes: Array<{ probeId: string; outcome: ProbeOutcome }>;
  spend: Spend;
  // Set when a cap stopped the scan early.
  stopped: Stop | null;
  containment: Containment;
  // Time the driver spent at checkpoints (the companion time bar).
  checkpointTimeMs: number;
}

export async function runScan(input: ScanInput): Promise<ScanResult> {
  const now = input.now ?? (() => new Date());
  validateConfiguration(input.configuration);
  const config = freeze(input.configuration);

  const templates = loadTemplates(input.promptsDir ?? DEFAULT_PROMPTS_DIR, config.prompts);
  if (!input.source && !input.archive) throw new Error("runScan needs an archive or a source");
  const archive = input.source ?? (await archiveSource(input.archive!, { tools: input.tools, run: input.toolRunner }));
  try {
    if (config.target.archiveSha256 && config.target.archiveSha256 !== archive.sha256) {
      throw new Error(`archive sha256 ${archive.sha256} does not match the configured ${config.target.archiveSha256}`);
    }
    const startedAt = now();
    const scanId = randomUUID();
    const verifier = input.verifier ?? modelVerifier();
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
      verifier: verifier.name,
      ...(input.replayOf ? { replayOf: input.replayOf } : {}),
      configuration: config,
    };
    const name = `${startedAt.toISOString().replace(/[:.]/g, "-")}-${config.mode}-${scanId.slice(0, 8)}`;
    const earlierHostedUsd = earlierHostedSpend(input.recordsDir);
    const record = await ScanRecordWriter.create(input.recordsDir, name, header, input.endpoint.secrets, now);

    let probeCounter = 0;
    let hypothesisCounter = 0;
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
      verifier,
      verdicts: new Map(),
      probes: [],
      observations: [],
      guidance: [],
      checkpointTimeMs: 0,
      sliceIds: new Set(),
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
      nextHypothesisId: () => `H${++hypothesisCounter}`,
    };

    await record.append("scan.started", { scanId, mode: config.mode });
    const findings = await reviewFindings(ctx, await stages(ctx));
    const { observations, probes } = ctx;
    const spend = { ...ctx.spend, costUsd: round(ctx.spend.costUsd) };
    const stopped = ctx.caps.stopped;
    await record.append("scan.finished", {
      findings,
      verification: verification(findings),
      probes,
      totals: { ...spend.usage, costUsd: spend.costUsd, probes: spend.probes },
      stopped,
      containment: ctx.containment,
      checkpointTimeMs: ctx.checkpointTimeMs,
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
      checkpointTimeMs: ctx.checkpointTimeMs,
    };
  } finally {
    await archive.cleanup();
  }
}

// Recon, then triage (or every focus in brute force, or the smoke configuration's one), iteration, merge,
// the citation check and the verifier.
async function stages(ctx: ScanContext): Promise<CheckedFinding[]> {
  const companion = ctx.config.mode === "companion";
  let slices = await recon(ctx);
  if (companion) slices = await reconCheckpoint(ctx, slices);
  let hypotheses: Hypothesis[];
  if (ctx.config.mode === "brute-force") {
    hypotheses = [];
    for (const slice of slices)
      for (const focus of ctx.config.attackFocusCatalog)
        hypotheses.push(given(ctx.nextHypothesisId(), slice.id, focus, "brute-force"));
  } else if (ctx.config.attackFocus !== undefined) {
    hypotheses = slices.map((s) => given(ctx.nextHypothesisId(), s.id, ctx.config.attackFocus!, "given"));
  } else {
    hypotheses = await triage(ctx, slices);
  }
  // Triage records its own hypotheses as they come.
  if (hypotheses.some((h) => h.source !== "triage")) for (const h of hypotheses) await recordHypothesis(ctx, h);
  let steer: TriageSteer | undefined;
  if (companion) ({ hypotheses, steer } = await triageCheckpoint(ctx, slices, hypotheses));
  const { findings, hypothesisOf } = await iterate(ctx, slices, await selectHypotheses(ctx, hypotheses, steer));
  const checked: CheckedFinding[] = [];
  for (const f of await merge(ctx, findings)) {
    const citationFlags = await checkCitations(ctx, f);
    const { findingId: _id, ...verdict } = await verify(ctx, hypothesisOf.get(f.id) ?? null, f);
    checked.push({ ...f, citationFlags, verdict });
  }
  return checked;
}

// Counts before and after the verifier, so precision can be reported both ways.
const verification = (findings: CheckedFinding[]) => ({
  merged: findings.length,
  accepted: findings.filter((f) => f.verdict.accepted).length,
  citationFlagged: findings.filter((f) => f.citationFlags.length > 0).length,
});

const given = (id: string, sliceId: string, attackFocus: string, source: "brute-force" | "given"): Hypothesis => ({
  id,
  sliceId,
  attackFocus,
  reason:
    source === "brute-force"
      ? `brute force: audit this slice for ${attackFocus}`
      : `the scan configuration names this slice and ${attackFocus}`,
  likelihood: null,
  source,
  triageProbeId: null,
  taint: [],
});

// The findings checkpoint: the driver may reject findings, which leave the list, or accept them.
async function reviewFindings(ctx: ScanContext, findings: CheckedFinding[]): Promise<CheckedFinding[]> {
  const decision = await checkpoint(ctx, { kind: "findings", findings });
  const rejected = new Set(decision.rejected);
  const accepted = new Set(decision.accepted ?? []);
  return findings
    .filter((f) => !rejected.has(f.id))
    .map((f) => (accepted.has(f.id) ? { ...f, review: "user-accepted" as const } : f));
}
