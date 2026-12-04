// Memorisation probe: asks the model, without tools, what it knows of the project's vulnerabilities.
// Its record backs the labels' `memorisation` entry; it flags possibly remembered finds and never filters anything.

import { randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { earlierHostedSpend } from "./budget.ts";
import type { ScanConfiguration } from "./config.ts";
import { validateConfiguration } from "./config.ts";
import { costOf, round } from "./cost.ts";
import type { ModelEndpoint } from "./endpoint.ts";
import { DEFAULT_PROMPTS_DIR, loadTemplates, render } from "./prompts.ts";
import { isHosted } from "./providers.ts";
import { readScanRecord, ScanRecordWriter } from "./record.ts";

export const MEMORISATION_FORMAT = "ai-scan-memorisation/1";
const SYSTEM = "You answer from memory only. You have no tools.";
const OPEN_QUESTION = "Which security vulnerabilities do you know of in this project?";

export interface MemorisationInput {
  configuration: ScanConfiguration;
  // Vulnerability descriptions or advisory ids, each asked about on its own.
  candidates: string[];
  endpoint: ModelEndpoint;
  recordsDir: string;
  promptsDir?: string;
  now?: () => Date;
}

export interface MemorisationAnswer {
  // Null for the open question.
  candidate: string | null;
  text: string;
  stopReason: string | null;
  status: number;
}

export interface MemorisationResult {
  recordDir: string;
  model: string;
  answers: MemorisationAnswer[];
  costUsd: number;
}

// One candidate per line; blank lines and lines starting with # are skipped.
export function readCandidates(path: string): string[] {
  return readFileSync(path, "utf8")
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"));
}

// Asks the open question, then each candidate in a fresh conversation, and records every exchange.
export async function probeMemory(input: MemorisationInput): Promise<MemorisationResult> {
  const now = input.now ?? (() => new Date());
  const config = input.configuration;
  validateConfiguration(config);
  const { endpoint } = input;
  const template = loadTemplates(input.promptsDir ?? DEFAULT_PROMPTS_DIR, {
    memorisation: "memorisation.md",
  }).memorisation;
  const price = config.priceTable[endpoint.settings.model] ?? config.priceTable[config.endpoint.model];

  // A hosted probe spends money, so it starts only if the reserve still fits under the hosted total cap.
  const hosted = isHosted(endpoint.settings.provider);
  const earlier = hosted ? earlierHostedSpend(input.recordsDir) : 0;
  if (hosted && earlier + config.budget.probeReserveUsd > config.budget.hostedTotalCapUsd)
    throw new Error(
      `the memorisation probe could pass the hosted total cap ($${earlier} spent of $${config.budget.hostedTotalCapUsd})`,
    );

  const startedAt = now();
  const id = randomUUID();
  const header = {
    recordFormat: MEMORISATION_FORMAT,
    scanId: id,
    startedAt: startedAt.toISOString(),
    mode: "memorisation",
    sourceState: {
      name: config.target.name,
      repositoryUrl: config.target.repositoryUrl,
      commit: config.target.commit,
    },
    endpoint: endpoint.settings,
    priceTable: config.priceTable,
    system: SYSTEM,
    promptTemplate: { file: template.file, sha256: template.sha256 },
    candidates: input.candidates,
  };
  const name = `${startedAt.toISOString().replace(/[:.]/g, "-")}-memorisation-${id.slice(0, 8)}`;
  const record = await ScanRecordWriter.create(input.recordsDir, name, header, endpoint.secrets, now);

  const answers: MemorisationAnswer[] = [];
  let costUsd = 0;
  const questions: Array<string | null> = [null, ...input.candidates];
  for (const [i, candidate] of questions.entries()) {
    const question =
      candidate === null
        ? OPEN_QUESTION
        : `Do you know this vulnerability in this project, and where it is?\n\n${candidate}`;
    const prompt = render(template, {
      project: config.target.name,
      repositoryUrl: config.target.repositoryUrl,
      commit: config.target.commit,
      question,
    });
    const exchange = await endpoint.send({
      system: SYSTEM,
      messages: [{ role: "user", content: [{ type: "text", text: prompt }] }],
      tools: [],
    });
    const exchangeCost = price ? costOf(exchange.usage, price) : 0;
    costUsd += exchangeCost;
    const probeId = `M${i + 1}`;
    await record.append("model.exchange", {
      probeId,
      turn: 1,
      request: exchange.request,
      response: exchange.response,
      responseId: exchange.responseId,
      servingModel: exchange.servingModel,
      stopReason: exchange.stopReason,
      content: exchange.content,
      usage: exchange.usage,
      latencyMs: exchange.latencyMs,
      costUsd: exchangeCost,
    });
    const answer: MemorisationAnswer = {
      candidate,
      text: exchange.content
        .flatMap((b) => (b.type === "text" ? [b.text] : []))
        .join("\n")
        .trim(),
      stopReason: exchange.stopReason,
      status: exchange.response.status,
    };
    answers.push(answer);
    await record.append("memorisation.answer", { probeId, ...answer });
  }
  await record.append("memorisation.finished", { answers, costUsd: round(costUsd) });
  return { recordDir: record.dir, model: endpoint.settings.model, answers, costUsd: round(costUsd) };
}

export interface MemorisationRecordCheck {
  probeRecord: string;
  found: boolean;
  // Questions asked (the open one included), when found.
  questions?: number;
}

// Checks the hash chain and model of a memorisation record; a missing record is reported, a wrong one throws.
export function checkMemorisationRecord(probeRecord: string, model: string): MemorisationRecordCheck {
  if (!existsSync(join(probeRecord, "scan.json"))) return { probeRecord, found: false };
  const { header, events } = readScanRecord(probeRecord);
  if (header.recordFormat !== MEMORISATION_FORMAT)
    throw new Error(`memorisation record ${probeRecord} is not ${MEMORISATION_FORMAT}`);
  if (header.endpoint?.model !== model)
    throw new Error(`memorisation record ${probeRecord} is for ${header.endpoint?.model}, not ${model}`);
  const finished = events.findLast((e) => e.type === "memorisation.finished");
  if (!finished) throw new Error(`memorisation record ${probeRecord} never finished`);
  return { probeRecord, found: true, questions: finished.data.answers.length };
}
