// Lineage: walks a finding back through its verdict, citation check, merges, probe and the guidance it got,
// hypothesis and slice to the first event of the scan record.

import { readScanRecord } from "./record.ts";
import type { ScanEvent } from "./record.ts";

export interface LineageStep {
  kind: "finding" | "verdict" | "citation" | "merge" | "probe" | "guidance" | "hypothesis" | "slice" | "scan";
  // Event the step comes from; null when it comes from the scan configuration in scan.json.
  seq: number | null;
  type: string;
  summary: string;
}

export function lineage(recordDir: string, findingId: string): LineageStep[] {
  const { header, events } = readScanRecord(recordDir);
  const step = (kind: LineageStep["kind"], e: ScanEvent<any>, summary: string): LineageStep => ({
    kind,
    seq: e.seq,
    type: e.type,
    summary,
  });
  const holds = (e: ScanEvent<any>) =>
    Array.isArray(e.data?.findings) && e.data.findings.some((f: { id?: string }) => f.id === findingId);

  // The latest event holding the finding: scan.finished, or probe.finished if a checkpoint dropped it.
  const found = events.findLast(holds);
  if (!found) throw new Error(`no finding ${findingId} in ${recordDir}`);
  const finding = found.data.findings.find((f: { id: string }) => f.id === findingId);
  const steps = [
    step("finding", found, `${finding.id} ${finding.severity} ${finding.cwe} ${finding.file}:${finding.startLine}`),
  ];

  // After iteration: the finding's verdict and verifier probe, its citation check, then the merges it took part in.
  const verdict = events.find((e) => e.type === "verifier.verdict" && e.data?.findingId === findingId);
  if (verdict) {
    const v = verdict.data;
    const said = v.accepted ? "accepted" : "not accepted";
    steps.push(step("verdict", verdict, `${findingId} ${said} by the ${v.verifier} verifier: ${v.reason}`));
    const started = v.probeId && events.find((e) => e.type === "probe.started" && e.data?.probeId === v.probeId);
    if (started) steps.push(step("probe", started, `${v.probeId} verifier probe`));
  }
  const citations = events.find((e) => e.type === "citation.check" && e.data?.findingId === findingId);
  if (citations) {
    const flags: Array<{ flag: string }> = citations.data.flags;
    const summary = flags.length
      ? `${flags.length} citation flags: ${flags.map((f) => f.flag).join(", ")}`
      : `no citation flags on ${citations.data.citations} citations`;
    steps.push(step("citation", citations, summary));
  }
  for (const m of events.filter(
    (e) => e.type === "merge.decision" && (e.data.keptId === findingId || e.data.mergedIds.includes(findingId)),
  ))
    steps.push(
      step("merge", m, `${m.data.by} merge: ${m.data.mergedIds.join(", ")} into ${m.data.keptId} (${m.data.reason})`),
    );

  const byProbe = (type: string) => events.find((e) => e.type === type && e.data?.probeId === finding.probeId);
  const probeFinished = byProbe("probe.finished");
  if (probeFinished && probeFinished !== found)
    steps.push(step("probe", probeFinished, `${finding.probeId} finished: ${probeFinished.data.outcome}`));
  const probeStarted = byProbe("probe.started");
  if (!probeStarted) throw new Error(`probe ${finding.probeId} has no probe.started event`);
  const spec = probeStarted.data;
  steps.push(
    step("probe", probeStarted, `${spec.probeId} started by ${spec.startedBy}: ${spec.kind}, ${spec.attackFocus}`),
  );
  // The guidance the probe received, from a companion checkpoint.
  for (const id of spec.guidance ?? []) {
    const g = events.find((e) => e.type === "guidance" && e.data?.guidanceId === id);
    if (!g) throw new Error(`probe ${spec.probeId} names guidance ${id}, which has no event`);
    const { target, author, text } = g.data;
    steps.push(step("guidance", g, `${id} on ${target.kind} ${target.id} from ${author}: ${text}`));
  }

  // Hypotheses and recon slices are the earliest non-probe events naming them.
  const firstNaming = (key: string, id: string) =>
    events.find((e) => !e.type.startsWith("probe.") && (e.data?.[key] === id || e.data?.id === id));
  // The probe that produced a hypothesis (triage) or a slice (recon), when one did.
  const producedBy = (probeId: string | null | undefined, what: string) => {
    if (!probeId) return;
    const started = events.find((e) => e.type === "probe.started" && e.data?.probeId === probeId);
    if (!started) throw new Error(`${what} names probe ${probeId}, which has no probe.started event`);
    steps.push(step("probe", started, `${probeId} ${started.data.kind} probe`));
  };
  if (spec.hypothesisId) {
    const h = firstNaming("hypothesisId", spec.hypothesisId);
    if (!h) throw new Error(`hypothesis ${spec.hypothesisId} has no event`);
    const d = h.data;
    const likelihood = d.likelihood === null || d.likelihood === undefined ? "" : `, likelihood ${d.likelihood}`;
    steps.push(step("hypothesis", h, `${spec.hypothesisId} ${d.attackFocus ?? ""} (${d.source ?? "?"}${likelihood})`));
    producedBy(d.probeId, `hypothesis ${spec.hypothesisId}`);
  }
  const sliceEvent = firstNaming("sliceId", spec.sliceId);
  const slice = header.configuration?.slices?.find((s: { id: string }) => s.id === spec.sliceId);
  const title = sliceEvent?.data?.title ?? slice?.title;
  const sliceSummary = `${spec.sliceId}${title ? ` ${title}` : ""}`;
  steps.push(
    sliceEvent
      ? step("slice", sliceEvent, sliceSummary)
      : { kind: "slice", seq: null, type: "scan.json configuration", summary: sliceSummary },
  );
  producedBy(sliceEvent?.data?.probeId, `slice ${spec.sliceId}`);

  if (events[0] && steps.at(-1)!.seq !== 0)
    steps.push(step("scan", events[0], `scan ${header.scanId} (${header.mode})`));
  return steps;
}
