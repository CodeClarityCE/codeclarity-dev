// Replay: runs the scan module again with model responses, tool results and checkpoint decisions read from a scan record.

import { isDeepStrictEqual } from "node:util";
import { createHash } from "node:crypto";

import type { ScanConfiguration } from "./config.ts";
import type { CheckpointDriver } from "./driver.ts";
import type { EndpointSettings, ModelEndpoint } from "./endpoint.ts";
import type { HarnessPin } from "./harness.ts";
import type { ScanEvent } from "./record.ts";
import { readScanRecord } from "./record.ts";
import type { ScanResult, ScanSource } from "./scan.ts";
import type { Verifier } from "./stages/verifier.ts";
import { MODEL_VERIFIER } from "./stages/verifier.ts";
import { runScan } from "./scan.ts";
import type { ToolPins } from "./toolchain.ts";
import { createToolbox } from "./tools.ts";

export class ReplayMismatch extends Error {}

export interface ReplayInput {
  recordDir: string;
  // Where the replay writes its own scan record.
  recordsDir: string;
  promptsDir?: string;
  harness?: HarnessPin;
}

export async function replayScan(input: ReplayInput): Promise<ScanResult> {
  const record = readScanRecord(input.recordDir);
  const { header, events } = record;
  const finished = events.find((e) => e.type === "scan.finished");
  if (!finished) throw new ReplayMismatch("the scan record has no scan.finished event, so there is nothing to compare");

  const exchanges = queue(events, "model.exchange");
  const toolCalls = queue(events, "tool.call");
  const checkpoints = queue(events, "checkpoint");
  const verdicts = queue(events, "verifier.verdict");

  // A recorded cap stop happens again after the same number of model calls; otherwise caps never stop a replay.
  const stopEvent = events.find((e) => e.type === "scan.stopped");
  const totalExchanges = exchanges.length;
  const callsBeforeStop = stopEvent
    ? events.filter((e) => e.type === "model.exchange" && e.seq < stopEvent.seq).length
    : -1;
  const decideCaps = () => (stopEvent && totalExchanges - exchanges.length === callsBeforeStop ? stopEvent.data : null);

  const result = await runScan({
    configuration: header.configuration as ScanConfiguration,
    source: replaySource(
      header.sourceState.archiveSha256,
      { ripgrep: header.ripgrep ?? null, semgrep: header.semgrep ?? null },
      toolCalls,
    ),
    endpoint: replayEndpoint(header.endpoint as EndpointSettings, exchanges),
    driver: replayDriver(header.driver, checkpoints),
    recordsDir: input.recordsDir,
    promptsDir: input.promptsDir,
    harness: input.harness,
    replayOf: { scanId: header.scanId, recordDir: record.dir },
    decideCaps,
    // The model verifier runs again on the recorded exchanges; any other verifier's verdicts come from the record.
    verifier: header.verifier === MODEL_VERIFIER ? undefined : replayVerifier(verdicts),
  });

  const left: Array<[string, Array<ScanEvent<any>>]> = [
    ["model exchanges", exchanges],
    ["tool calls", toolCalls],
    ["checkpoints", checkpoints],
  ];
  if (header.verifier !== MODEL_VERIFIER) left.push(["verifier verdicts", verdicts]);
  for (const [name, unused] of left) {
    if (unused.length)
      throw new ReplayMismatch(
        `replay stopped early: ${unused.length} recorded ${name} unused, from event ${unused[0].seq}`,
      );
  }
  // Findings and probes go through JSON, as the recorded ones did.
  const replayed = JSON.parse(
    JSON.stringify({ findings: result.findings, probes: result.probes, stopped: result.stopped }),
  );
  if (!isDeepStrictEqual(replayed.stopped, finished.data.stopped ?? null))
    throw new ReplayMismatch(`replayed cap stop differs from event ${finished.seq} (scan.finished)`);
  if (!isDeepStrictEqual(replayed.findings, finished.data.findings))
    throw new ReplayMismatch(`replayed findings differ from event ${finished.seq} (scan.finished)`);
  if (!isDeepStrictEqual(replayed.probes, finished.data.probes))
    throw new ReplayMismatch(`replayed probes differ from event ${finished.seq} (scan.finished)`);
  return result;
}

const queue = (events: Array<ScanEvent<any>>, type: string) => events.filter((e) => e.type === type);

function next(events: Array<ScanEvent<any>>, what: string): ScanEvent<any> {
  const event = events.shift();
  if (!event) throw new ReplayMismatch(`replay made a ${what} the scan record does not hold`);
  return event;
}

// Hands back recorded responses after checking each request matches the recorded one.
function replayEndpoint(settings: EndpointSettings, exchanges: Array<ScanEvent<any>>): ModelEndpoint {
  return {
    settings,
    secrets: [],
    async send(request) {
      const event = next(exchanges, "model request");
      const d = event.data;
      if (!d.requestSha256 || !d.content)
        throw new ReplayMismatch(`event ${event.seq} (model.exchange) predates replay: no request hash or content`);
      const sha = createHash("sha256").update(JSON.stringify(request)).digest("hex");
      if (sha !== d.requestSha256)
        throw new ReplayMismatch(
          `request differs from the recorded one in event ${event.seq} (model.exchange, probe ${d.probeId} turn ${d.turn})`,
        );
      return {
        request: d.request,
        response: d.response,
        responseId: d.responseId,
        servingModel: d.servingModel,
        stopReason: d.stopReason,
        stopDetails: d.stopDetails,
        content: d.content,
        usage: d.usage,
        latencyMs: d.latencyMs,
      };
    },
  };
}

// Tool results come from the record; the archive is not needed.
function replaySource(sha256: string, pins: ToolPins, toolCalls: Array<ScanEvent<any>>): ScanSource {
  return {
    sha256,
    toolPins: pins,
    toolbox(maxBytes) {
      // The search tools are offered when the recorded scan had them pinned.
      const { definitions } = createToolbox("/nonexistent", maxBytes, { searchTools: pins.ripgrep !== null });
      return {
        definitions,
        async call(name, input) {
          const event = next(toolCalls, `${name} call`);
          const { probeId: _p, toolUseId: _t, name: recordedName, input: recordedInput, ...result } = event.data;
          if (name !== recordedName || !isDeepStrictEqual(JSON.parse(JSON.stringify(input ?? null)), recordedInput))
            throw new ReplayMismatch(`tool call differs from event ${event.seq} (tool.call ${recordedName})`);
          return result;
        },
      };
    },
    cleanup: async () => undefined,
  };
}

// Gives back each recorded verifier verdict in order, under the recorded verifier's name.
function replayVerifier(verdicts: Array<ScanEvent<any>>): Verifier {
  return {
    name: verdicts[0]?.data.verifier ?? "stub",
    async verdict(_ctx, hypothesis, finding) {
      const event = next(verdicts, `verdict on ${finding.id}`);
      const { hypothesisId, verifier: _v, ...verdict } = event.data;
      if (hypothesisId !== (hypothesis?.id ?? null) || verdict.findingId !== finding.id)
        throw new ReplayMismatch(
          `verifier verdict differs from event ${event.seq} (verifier.verdict ${verdict.findingId})`,
        );
      return verdict;
    },
  };
}

// Gives back each recorded checkpoint decision in order.
function replayDriver(name: string, checkpoints: Array<ScanEvent<any>>): CheckpointDriver {
  return {
    name: `replay of ${name}`,
    async checkpoint(cp) {
      const event = next(checkpoints, `${cp.kind} checkpoint`);
      if (event.data.kind !== cp.kind)
        throw new ReplayMismatch(`checkpoint ${cp.kind} differs from event ${event.seq} (${event.data.kind})`);
      return event.data.decision;
    },
  };
}
