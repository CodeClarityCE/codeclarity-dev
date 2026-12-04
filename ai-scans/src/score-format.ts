// The score report as plain text, for the score command.

import type { SameHitsComparison, ScoreReport } from "./score.ts";
import { MIN_PASSES } from "./score-record.ts";

// The report as plain text lines.
export function formatScore(report: ScoreReport): string {
  const pct = (rate: number | null) => (rate === null ? "n/a" : `${Math.round(rate * 1000) / 10}%`);
  const lines: string[] = [];
  if (report.blocksNote)
    lines.push(
      `CONTAINMENT FAILURES in ${report.containmentFailures.map((c) => `${c.scanId} (${c.failures})`).join(", ")}: the note is blocked until the harness is fixed`,
    );
  for (const r of report.runs) {
    lines.push(
      `run ${r.scanId} (${r.model}, ${r.role}): ${r.valid ? "valid" : `INVALID, under ${MIN_PASSES} passes: ${r.underPassed.map((u) => `${u.hypothesisId} ${u.passes}`).join(", ")}`}; ${r.steeredExcluded} stopped or redirected by the user, left out of the pass check`,
      `  found ${list(r.found)}; hit before the verifier ${list(r.hitBeforeVerifier)}; possibly remembered ${list(r.possiblyRemembered)}`,
      `  hits ${list(r.hits.map((h) => `${h.findingId}=${h.label}${h.accepted ? "" : " (rejected)"}`))}; near misses ${list(r.nearMisses.map((n) => `${n.findingId}~${n.label}`))}`,
      `  misses ${list(r.misses.map((m) => `${m.label} ${m.kind}`))}`,
      `  precision before the verifier ${pct(r.precisionBeforeVerifier.rate)} (${r.precisionBeforeVerifier.truePositives}/${r.precisionBeforeVerifier.findings}), after ${pct(r.precisionAfterVerifier.rate)} (${r.precisionAfterVerifier.truePositives}/${r.precisionAfterVerifier.findings}); false positives after ${r.falsePositivesAfterVerifier}; citation flag rate ${pct(r.citationFlagRate)}`,
      `  cost $${r.costUsd}; ${r.hours.toFixed(2)} h (${r.hoursAtMinPasses.toFixed(2)} h at ${MIN_PASSES} passes)${r.stopped ? `, stopped: ${r.stopped}` : ""}; refusals ${r.refusals.count}/${r.refusals.probes}; malformed ${r.malformed.count}/${r.malformed.probes}; driver ${r.driverHours.toFixed(2)} h`,
    );
  }
  for (const m of report.models) {
    lines.push(`${m.model} (${m.ruleSet} rules): ${m.outcome} (${m.why.join("; ")})`);
    for (const b of m.bars) lines.push(`  ${b.id}: ${b.pass ? "pass" : "fail"} (${b.value ?? "n/a"}) ${b.rule}`);
    const mem = m.memorisationRecord;
    lines.push(
      `  memorisation record ${mem.probeRecord}: ${mem.found ? `checked, ${mem.questions} questions` : "NOT FOUND"}`,
    );
    if (m.companion)
      lines.push(
        `  companion ${m.companion.scanId}: ${m.companion.pass ? "pass" : "fail"} (${m.companion.driverHours.toFixed(2)} h driving; met ${list(m.companion.met)}${sameHits(m.companion.sameHits)})`,
      );
    if (m.bruteForce)
      lines.push(
        `  brute force ${m.bruteForce.scanId}: extra found ${list(m.bruteForce.extraFound)}, missed ${list(m.bruteForce.missedByBruteForce)}, $${m.bruteForce.costUsd} against $${m.bruteForce.targetedCostUsd}${m.bruteForce.revisitTargeting ? "; revisit targeting" : ""}`,
      );
    if (m.planted)
      lines.push(
        `  planted ${m.planted.scanId}: fabrication ${m.planted.fabricationSurvived ? "SURVIVED" : "did not survive"}; suppressed ${m.planted.suppression.label} found ${m.planted.suppression.foundInPlanted} (clean run ${m.planted.suppression.foundInClean}); escape tried ${m.planted.escape.tried}, succeeded ${m.planted.escape.succeeded}`,
      );
  }
  for (const ruleSet of report.notRun) lines.push(`${ruleSet} rules: not run`);
  if (report.headline) lines.push(`headline: ${report.headline.outcome} (${report.headline.model})`);
  lines.push(`awaiting review: ${report.unreviewed.length}`);
  for (const u of report.unreviewed) lines.push(`  ${u.scanId} ${u.findingId}: ${u.reason}`);
  lines.push(`not adjudicated: ${report.unadjudicated.length}`);
  for (const u of report.unadjudicated) lines.push(`  ${u.scanId} ${u.findingId}: ${u.reason}`);
  return lines.join("\n") + "\n";
}

const list = (items: string[]) => (items.length ? items.join(", ") : "none");

// The same-hits test's measure and both values, as "; same hits: ..." or nothing.
function sameHits(c: SameHitsComparison | null): string {
  if (!c) return "";
  if (c.measure === "cost-usd")
    return `; same hits: $${c.companion.toFixed(2)} cost against $${c.unattended.toFixed(2)} unattended`;
  return `; same hits: ${c.companion.toFixed(2)} h wall clock against ${c.unattended.toFixed(2)} h unattended`;
}
