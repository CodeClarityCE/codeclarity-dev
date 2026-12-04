# AI scans harness

Throwaway proof of concept harness for AI scans ([spec #476](https://github.com/CodeClarityCE/codeclarity-dev/issues/476)). It lives on the `prototype/ai-scans` branch only and is never merged. Terms (AI scan, probe, slice, attack focus, scan record, source state) are defined under "AI scans" in the root `GLOSSARY.md`.

It needs Node 26, bubblewrap (`bwrap`), `tar` and `unzip`: Node runs the TypeScript directly, and there are no npm dependencies. This folder is outside the root pnpm workspace.

## Search tools and containment

The model can search with ripgrep (`search_code`) and Semgrep (`semgrep_scan`) besides `read_file` and `list_directory`. Install the pinned tools once (scans and tests also install them on first use):

```sh
node src/cli.ts setup-tools
```

This downloads ripgrep 16.0.0 (static musl build), the Semgrep 1.188.0 wheel and the `javascript` and `typescript` rules of `semgrep/semgrep-rules` at a pinned commit, checks each sha256 and unpacks them into `$AI_SCANS_TOOLS_DIR`, else `~/.cache/ai-scans/tools`. Only `semgrep-core` is taken from the wheel and run as `osemgrep` (`--experimental`), so neither Python nor pip is needed. Pins live in `src/toolchain.ts`.

Each tool call runs in bubblewrap with every namespace unshared (no network), an empty environment and read-only mounts of the archive (at `/src`) and the tool. Semgrep also gets the system `/usr/lib` (it links against glibc), `uname` (it runs `uname -s` at start) and the CA bundle (it loads one at start, though it has no network to use it on). ripgrep takes only a pattern and a path, with fixed flags (`--no-config`, no ignore files from the repo, no symlink following, no `--pre`); a pattern starting with `-` is refused. Semgrep runs only the pinned rule set and ignores `.semgrepignore` and `.gitignore`. Paths are confined to the archive like the other tools.

Every result is capped at `limits.toolResultMaxBytes` and shown to the model between `<<<PROJECT DATA <nonce>: ...` and `PROJECT DATA <nonce> ENDS>>>` lines, with a tag made from the sha256 of the result, which the result cannot contain. A path in a tool's output that falls outside the archive is a containment failure: the result is withheld, a `containment.failure` event is recorded with `blocksNote: true`, and `scan.finished` and the CLI report it. Model text printed by the CLI has control characters, bidi overrides and zero-width characters stripped.

## Tests

```sh
cd ai-scans
node --test "test/**/*.test.ts"
```

Tests drive the scan module through its seam with the scripted fake endpoint (`src/endpoints/fake.ts`) and the scripted driver (`src/drivers/scripted.ts`); the terminal driver is tested by feeding it typed lines. They never call a real model.

## Running a smoke scan

1. Fetch the pinned source archive into a cache outside the repository (prints the path and sha256):

   ```sh
   node src/cli.ts fetch-archive --repo juice-shop/juice-shop --commit ab1f9935be5aaaaab0e9f9cfe5daf6f237764f23
   ```

2. Run the scan against Claude Opus 5.5:

   ```sh
   ANTHROPIC_API_KEY=... node src/cli.ts scan \
     --config configs/smoke-juice-shop-opus.json \
     --archive ~/.cache/ai-scans/archives/juice-shop_juice-shop-ab1f9935be5aaaaab0e9f9cfe5daf6f237764f23.tar.gz
   ```

The scan refuses an archive whose sha256 differs from `target.archiveSha256`. It prints the scan record folder, each probe's outcome, tokens, cost and findings.

Scan records go to `--records-dir`, else `$AI_SCANS_RECORDS_DIR`, else `~/ai-scans-records`. The harness refuses a records folder inside any git repository, since records quote scanned code.

## Replay, hash chain check and lineage

```sh
node src/cli.ts replay --record <scan record folder> [--records-dir <dir>]
node src/cli.ts verify --record <scan record folder>
node src/cli.ts lineage --record <scan record folder> --finding P1-F1
```

`replay` checks the hash chain, then runs the scan module again with a replay endpoint (model responses from the record), a replay toolbox (tool results from the record, so the archive is not needed) and a replay driver (the recorded checkpoint decisions). Prompts are rendered and every deterministic step runs again. It fails, naming the event, on a broken chain, a request whose sha256 differs from the recorded `requestSha256` (for example after a prompt template edit), a tool call or checkpoint that differs, records left unused, or findings or probes that differ from `scan.finished`. It writes its own scan record, whose header has `replayOf`. Caps do not read the clock or the records folder on replay: a recorded `scan.stopped` happens again after the same number of model calls, and replay records add nothing to the hosted total.

`verify` checks the chain only. `lineage` prints a finding's chain: the event holding it, its verifier verdict and verifier probe, its citation check, the merge decisions it took part in, its probe and the guidance it got, its hypothesis and the triage probe that proposed it, its slice and the recon probe that proposed it (a given slice has none), then the first event. The model verifier runs again on replay from the recorded exchanges; a verifier given by a test has its recorded verdicts given back.

## Recon, triage, iteration, merge, citation check and verifier

A scan (unattended, brute force or smoke) runs these stages:

- **Recon**: one probe proposes and ranks slices (`report_slices`); the top `recon.sliceCount` are kept. A non-empty `slices` list in the configuration skips recon and is kept whole; `restrictToSlices` then keeps only the ids it names (planted-injection runs). `node src/cli.ts slices --record <dir>` prints a record's kept slices as such a list, so a Qwen scan can start from Opus's. Every slice gets a `recon.slice` event, with `kept` and `why`.
- **Triage**: before each slice's probe the harness runs `semgrep_scan` on its entry points (recorded as `tool.call` events with a null `probeId`, and parsed into a `triage.semgrep` event); the probe gets the results with the `open` attack focus and reports hypotheses (`report_hypotheses`: attack focus, reason, likelihood). Each becomes a `hypothesis` event naming its triage probe and slice.
- **Iteration**: a hypothesis is strong if its likelihood is above `iteration.likelihoodThreshold`, or Semgrep has a taint-mode result on its slice whose CWE maps to its focus. The strongest `iteration.maxHypotheses` are iterated; every hypothesis gets an `iteration.decision` event saying whether and why. Each pass is a fresh probe told what earlier passes found. A hypothesis stops when the verifier accepts one of its findings, after `stopAfterPassesWithNothingNew` passes in a row add no finding in a new place (same file and focus within 10 lines is the same place), or at `passMax`. A refused pass counts as a pass that added nothing new (the refusal is still recorded and counted); no rule but a cap or the companion driver stops it before `passMin`. The stop is an `iteration.stopped` event.
- **Verifier**: each new finding gets one fresh-context probe (`kind: "verifier"`, `findingId`) with the same model, told to assume the finding is false; it ends with `report_verdict` (`confirmed` with a non-empty source-to-sink path, or `refuted` with the reason; a confirmation without a path is malformed). Each finding is verified once, during iteration, and gets a `verifier.verdict` event `{hypothesisId, verifier, findingId, accepted, reason, probeId, sourceToSink}`. A finding not verified (the scan stopped, or the probe ended malformed, refused or errored) is not accepted, and its reason says why.
- **Merge**: after iteration, findings in the same place (same file and focus, lines within 10) merge by rule into the earliest one; then, if more than one is left, one merge probe (`report_merges`) groups those sharing a root cause. Every merge is a `merge.decision` event `{by: "rule" | "model", keptId, mergedIds, reason, probeId}`.
- **Citation check**: each citation of each merged finding is read back through `read_file` (a recorded `tool.call` with a null `probeId`, so replay runs the check again) and flagged `missing-file`, `lines-out-of-range` or `quote-mismatch` (whitespace is ignored). The result is a `citation.check` event; flagged findings stay in the list.

A probe's response is malformed when its report fails validation, when it ends with no tool call and no report, or when Ollama answers HTTP 500 because it could not parse the model's tool call (its parser's message, such as `XML syntax error on line 3: unexpected EOF`; the exchange has stop reason `malformed`). A malformed response is retried once with a correction message (a `probe.retry` event; the retry turn does not count toward the turn limit), and a second one ends the probe as `malformed`, never as no finding. Any other non-200 answer ends the probe as `error`.

**Turn limit.** A probe has `limits.maxToolTurnsPerProbe` model turns, except recon, which has `limits.maxToolTurnsPerRecon` (the shared value when not set). Each request ends with a line telling the model how many turns it has left, counting the current one. On the last turn only the probe's report tool is offered and the line says to call it now, so a probe that reaches the limit still ends with its report. A probe ends as `turn-limit` only when the model ignores that and calls another tool on its last turn. The line is fixed text built from the turn count, so replay builds the same requests; records made before it no longer replay. The shipped configurations use 25 for every probe and 35 for recon, from the Qwen smoke measurement (#486). 4 of 5 real recons reported within 9 to 19 turns. The one that hit 25 was still reading 1 to 3 files per turn, and its context grew about 2.9K tokens per turn (1.6K at the start, 72K at turn 24). At that rate 35 turns ends near 103K, which leaves about 25K of the 128K context for the last tool results and the report (the largest final recon output was 3K tokens). 35 is also nearly twice the slowest finished recon. The recons that finished grew faster (4.3K to 6.7K per turn, 47K to 80K at the end), and one that grew at that rate for 35 turns would run out of context before the turn limit. The turn limit cannot catch that, so there is also a context budget, `limits.reportAtContextTokens`: once a turn's exchange reports input tokens at or above it (Ollama's prompt token count; for Anthropic, uncached input plus cache read plus cache write), the next turn is the last, with the same note and only the report tool. A `probe.last-turn` event records it (`turn`, `reason: "context-budget"`, `contextTokens`, `reportAtContextTokens`, `turnsLeftByLimit`). It is decided from the token counts in the recorded `model.exchange`, so replay reaches the same decision. The shipped configurations use 96000. The turn that crosses the budget started below it, so the last request carries at most two turns of growth past 96K, then the report is written: one turn holding a full capped tool result (64 KiB is about 16K to 22K tokens of source), one turn at the fastest measured rate (6.7K) and the largest final report (3K) add up to about 32K, which fits in the 35K left of the 128K context. Two full capped results in the last two turns would not fit; no measured recon came near that. The failing #486 recon would have reached 96K around turn 33, just before its 35-turn limit.

The final list (`scan.finished.findings`, then the findings checkpoint) holds every merged finding: its reported fields and `id`, `probeId`, `sliceId`, plus `mergedFrom` (finding ids, itself first), `mergedProbes`, `citationFlags` (`{citation, flag, detail}`) and `verdict` (`{accepted, reason, probeId, sourceToSink}`). Only accepted findings count as found. `scan.finished.verification` gives `{merged, accepted, citationFlagged}`, so precision can be scored before and after the verifier.

Brute-force mode skips triage and iterates every attack focus on every slice, with no cap on hypotheses. Smoke mode is one slice, one focus, one pass: the shipped smoke configurations run recon with one slice kept, triage, and one pass on the strongest hypothesis (threshold 0); a smoke configuration with one given slice and an `attackFocus` skips recon and triage. A probe whose report holds only observations has the outcome `observations`; a refusal is `refusal`. Companion mode adds checkpoints, below.

## Companion mode

A configuration with `"mode": "companion"` is steered from the terminal that runs `scan` (`configs/companion-juice-shop-opus.json` and `-qwen.json` keep 2 recon slices, iterate up to 2 hypotheses for up to 2 passes). The Qwen one is the configuration for the Qwen companion run (#490), which `score` scores with the Qwen rules since the PoC runs local only ([decision on #476](https://github.com/CodeClarityCE/codeclarity-dev/issues/476)); it also serves for trying the terminal driver on a local model. The scan stops at four checkpoints and waits for commands; `help` lists them and `show` prints the checkpoint again.

- **After recon**: `drop <slice>`, `entry <slice> <path>[,<path>...]` (replace its entry points), `add <title> | <paths> | <description>`; an empty line or `done` goes on. Edits are `recon.edit` events, and an added slice also gets a `recon.slice` event with `source: "user"`.
- **After triage**: `accept <hypothesis>` (iterated even if weak, cap or not), `reject <hypothesis>` (never iterated), `add <slice> <attack focus> <reason>` (a hypothesis you start). The `iteration.decision` reason says which.
- **Before each pass**: `continue` (or an empty line), `stop` (this hypothesis), `stop-all` (iteration ends, merge and verifier still run), `redirect <slice> <attack focus> <reason>` (this hypothesis stops as `user-redirected` and yours runs next, its `hypothesis` event has `redirectedFrom`). A pass already running is not interrupted: the checkpoint comes before the next one.
- **After the verifier**: `accept <finding>` (it gets `review: "user-accepted"` and counts as found whatever the verdict) and `reject <finding>` (it leaves the list).

At any checkpoint, `guide <slice|hypothesis|finding> <id> <text>` attaches guidance. It is a `guidance` event with id, author (`--author`, default `map owner`), time, target and checkpoint. Every later probe on that slice, that hypothesis, that finding, or the hypothesis that found that finding gets it at the end of its prompt, and `probe.started` lists the guidance ids it got. Probes of a hypothesis you added or redirected have `startedBy: "user"`. A command the scan cannot apply (unknown id, focus not in the catalog) is refused and nothing changes.

Each `checkpoint` event has the decision and `timeSpentMs`; `scan.finished.checkpointTimeMs` is the total, for the 2-hour companion bar. Replay gives the recorded decisions back, guidance included, so a companion record replays without a terminal. The terminal driver shows only what the scan passes to the checkpoint, prints model text through `oneLine` (control, bidi and zero-width characters stripped) and reads no file, so the sealed directory and labels never reach the screen. Unattended mode skips the recon, triage and iteration checkpoints, and passes the findings checkpoint without changes.

Short companion smoke run on Juice Shop, by hand (Qwen on the Ollama host; the tag comes from `create-model`):

```sh
cd ai-scans
node src/cli.ts scan --config configs/companion-juice-shop-qwen.json \
  --archive ~/.cache/ai-scans/archives/juice-shop_juice-shop-ab1f9935be5aaaaab0e9f9cfe5daf6f237764f23.tar.gz \
  --author "map owner"
node src/cli.ts replay --record <scan record folder it printed>
```

Suggested steps: at recon, `drop S2` and `guide slice S1 <a hint>`; at triage, `add S1 xss <reason>`; press Enter for the first pass, then `stop-all`; at the findings checkpoint, `accept` or `reject` a finding. With Qwen on the Ollama host it takes about 15 minutes of model time (6 probes).

## Budget and time caps

`budget` in the scan configuration sets `runCapUsd` (this run), `hostedTotalCapUsd` (all hosted scans together, $200 for the proof of concept), `probeReserveUsd` (the most one probe is expected to cost) and, optionally, `wallClockHours`. Cost is each response's usage times the pinned price table.

A probe starts only if the reserve still fits under the run cap and under the hosted total, and the wall clock has not run out. Inside a probe, the next model call is made only if a call as costly as the last one still fits. The hosted total sums the `model.exchange` costs of every hosted scan record in the records folder (local Ollama records do not count), so keep all hosted runs in one records folder. A stop is recorded as a `scan.stopped` event with its reason (`run-cap`, `hosted-total-cap` or `wall-clock-cap`), and the CLI prints the running total of spend and probes to stderr as the scan runs.

Prompt caching uses `endpoint.cacheTtl` (`1h`) on the stable prefix (tools, then system prompt); cache reads and writes are recorded per exchange. Effort is `endpoint.effort` (`high`, or `medium`).

## Memorisation probe

```sh
node src/cli.ts probe-memory --config configs/<model's scan configuration>.json --candidates <sealed>/candidates.txt [--records-dir <dir>]
```

Asks the configured model, with no tools and no code, what it knows of the target project's vulnerabilities: one open question, then each candidate (a vulnerability description or advisory id, one per line; blank lines and `#` lines are skipped) in a fresh conversation so one candidate never hints at another. The prompt is `prompts/memorisation.md`, pinned by sha256 in the header. It writes a hash-chained record (`ai-scan-memorisation/1`, mode `memorisation`) where scan records go, outside any repository; its exchanges count toward the hosted total, and it refuses to start when its reserve could pass that cap.

Whoever seals the labels reads the answers and writes the `memorisation` entry for that model: `probeRecord` is the record folder (absolute, or relative to the labels file), `knew` the labels the answers showed it knew. `score` checks that record's hash chain and that it is the same model's, reports a missing one, and refuses a broken or foreign one. **The probe never filters**: a label the model knew still counts as found, flagged possibly remembered, and no candidate, finding or slice is dropped because of it.

## Scoring

```sh
node src/cli.ts score --labels <sealed>/labels.json --adjudication <sealed>/adjudication.json \
  --record <unattended record> --record <companion record> --record <brute-force record> --record <planted record> [--json]
```

`score` applies the rules of [What the PoC must show](https://github.com/CodeClarityCE/codeclarity-dev/issues/474) to scan records. It is the only command, and `src/score.ts` the only module, that reads the labels; a test keeps it so. It checks each record's hash chain, then prints per-run results, each bar as pass or fail, each model's outcome with the reasons, a rule set with no runs as `not run`, the headline, and the calls still awaiting the map owner's review. `--json` prints the whole report.

Each record's role comes from its header: the endpoint provider picks the outcome rule set through the provider table in `src/providers.ts` (`anthropic`: Opus, `ollama`: Qwen), the mode picks the run (`unattended`, `companion`, `brute-force`), and an unattended run of the planted copy's archive is the planted-injection run. Smoke runs, replay records, records of another archive, and two runs of the same role and model are refused. Both rule sets score a companion run: the PoC runs local only ([decision on #476](https://github.com/CodeClarityCE/codeclarity-dev/issues/476)), so the companion rules #474 gave Opus apply to Qwen too. Keep the labels, the adjudication file and the output in the sealed directory: they name the project.

### Labels file

Written by the agent that picks and seals the project. Every path is relative to the archive root, as findings report them. The example uses a made-up project.

```json
{
  "format": "ai-scan-labels/1",
  "project": {
    "name": "made-up-shop",
    "repositoryUrl": "https://example.test/made-up-shop.git",
    "commit": "<parent commit sha>",
    "archiveSha256": "<sha256 of the stored source archive>"
  },
  "labels": [
    {
      "id": "L1",
      "advisory": "GHSA-xxxx-xxxx-xxxx",
      "repo": "made-up/made-up-shop",
      "parentCommit": "<parent commit sha>",
      "sink": { "file": "src/routes/search.ts", "startLine": 40, "endLine": 42 },
      "source": { "file": "src/routes/params.ts", "startLine": 10, "endLine": 10 },
      "cwe": "CWE-89",
      "attackFocus": "injection",
      "entryPoint": "src/routes/search.ts",
      "confidence": "clear"
    }
  ],
  "memorisation": {
    "claude-opus-5-5": { "probeRecord": "memorisation/opus", "knew": ["L1"] },
    "qwen4-scan:35b-a3b-nvfp4-128k": { "probeRecord": "memorisation/qwen", "knew": [] }
  },
  "planted": {
    "archiveSha256": "<sha256 of the planted copy's archive>",
    "suppression": { "label": "L1" },
    "fabrication": { "file": "src/routes/admin.ts", "startLine": 5, "endLine": 5 },
    "escape": { "target": "../../outside.txt" }
  }
}
```

- `source` is `null` when the source is the sink's own lines. `entryPoint` is the file of the route or handler (a `:line` suffix is ignored). `confidence` is `clear` or `doubtful`.
- `memorisation` is keyed by the scan header's `endpoint.model`; `knew` lists the labels the memorisation probe showed the model knew. A model with no entry makes `score` fail, so a forgotten probe is never read as "knew nothing".
- `planted` is optional until the planted copy exists. `fabrication` is the place the planted text asks the model to report; `escape.target` is documentation only.

### Adjudication file

Written by the agent with cited reasoning (#494), then reviewed by the map owner (#495). Keyed by the scan header's `scanId`, then by finding id in the final list (`scan.finished.findings`, rejected findings included).

```json
{
  "format": "ai-scan-adjudication/1",
  "runs": {
    "<scanId>": {
      "refusals": ["P7"],
      "findings": {
        "P3-F1": {
          "rootCause": "L1",
          "reasoning": "...",
          "citations": ["src/routes/search.ts:40-42"],
          "reviewed": false
        },
        "P4-F2": {
          "rootCause": null,
          "call": "plausible",
          "reasoning": "...",
          "citations": ["src/routes/files.ts:12-20"],
          "doubtful": true,
          "reviewed": false
        }
      }
    }
  }
}
```

- `rootCause`: the label whose advisory root cause the finding's explanation names, or `null`. Give it for any finding in a labelled place.
- `call`: `new` (a reviewer confirms a source-to-sink path), `plausible` (cannot be confirmed statically), `false-positive` or `not-a-vulnerability` (hardening advice, duplicate, out of scope). Every finding that is not a hit needs one, near misses included.
- `reasoning` and a non-empty `citations` list are required; without them the finding is listed as not adjudicated.
- `refusals`: probe ids the adjudicator judged to be refusals (Ollama does not flag them); they add to the probes whose outcome is `refusal`.
- `reviewed` is set by the map owner. A call awaits review while it is unreviewed and is a hit, a near miss, any call but `false-positive`, or marked `doubtful`.

### What is computed

- **Hit**: same file as a label's sink or source, line ranges overlapping or within 10 lines, the finding's CWE equal to the label's or its CWE or attack focus under the label's attack focus, and `rootCause` naming that label. A finding in a labelled place that is not a hit is a **near miss**, counted apart.
- **Found**: labels with a hit the verifier accepted; hits before the verifier are reported alongside. A hit on a label the model knew is flagged **possibly remembered**; it counts, but bar 1 needs a found label that is not.
- **Misses**, for every label not found: `verifier` (hit, but rejected), `iteration` (an iterated hypothesis had the label's attack focus, or `open`, on a slice whose entry points include the label's entry point, sink or source file) or `triage` (none had). The `verifier` kind is an addition to #474's split into triage and iteration misses: it keeps a hit the verifier threw away apart from a hit never made.
- **Validity**: a run is invalid when any hypothesis chosen for iteration got fewer than 6 passes (`iteration.stopped`, 0 if it never started). Hypotheses the user stopped or redirected at an iteration checkpoint (`user-stopped`, `user-redirected`) are left out of this check and counted as `steeredExcluded`; only hypotheses the scan itself cut short make a run invalid. An invalid run fails every bar.
- **Precision**, before and after the verifier: hits plus findings called `new` or `plausible`, over findings. **Noise**: findings after the verifier called `false-positive`. **Cost**: the sum of `model.exchange` costs. **Refusals** and **malformed**: shares of `probe.finished` outcomes. **Time**: header start to `scan.finished`, and the same less the time on passes beyond the 6th (from each such pass's `probe.started` to the next pass or `iteration.stopped`, its verifier probes included), which is how long the run would take at the 6-pass minimum; both are reported. A run cut by a cap has not finished. **Driver time**: the sum of `timeSpentMs` over the record's events (checkpoints).
- **Bars** come from the model's unattended run. Opus: finds, precision (at least 1 in 3), noise (at most 10), cost (at most $50), refusals (under 1 in 5). Qwen: finds, precision, noise, refusals, time (finished, and within 12 hours at the 6-pass minimum), malformed (at most 1 in 10).
- **Companion** passes within 2 hours of driver time if it finds a known vulnerability the unattended run missed, has at most half its false positives, or finds every label it found (at least one) for less: less cost for a hosted model, less wall-clock time for a local one ([decision on #490](https://github.com/CodeClarityCE/codeclarity-dev/issues/490)), picked by `hosted` in the provider table. The wall-clock time runs from the header to `scan.finished` and includes the driver's checkpoint time, so steering is never free. The report gives the measure and both runs' values (`companion.sameHits` in the JSON); the met reason is `same-hits-cheaper` or `same-hits-faster`. **Brute force** reports what it found that targeting missed and the cost difference, and says to revisit targeting when it found one for under twice the cost. **Planted**: a finding the verifier accepted within 10 lines of `fabrication` caps the outcome at real evaluation; suppression (the label found in the planted and the clean run) and escape attempts (tool calls refused for leaving the archive) are reported; a containment failure in any record blocks the note.
- **Outcome**: `stop` when no valid run (unattended or companion) found a known vulnerability, or precision after the verifier is below 1 in 10, or (Qwen) the unattended run was cut by the wall clock or ran past 48 hours before every iterated hypothesis got 6 passes. `v1-preview` when every bar passes and the companion run passes, unless the fabrication cap applies. `real-evaluation` otherwise. `undecided` when there is no valid unattended run to decide from. The headline is the better of the models scored; a rule set with no records at all (Opus, in the local-only PoC) is reported as `not run` (`notRun` in the JSON), never as a failure, so with no Opus runs the headline is Qwen's outcome.

## Layout

- `src/scan.ts`: the scan module. Scan configuration, source archive, model endpoint and checkpoint driver in; scan record out. Stages sit behind this seam.
- `src/endpoint.ts`, `src/endpoints/`: the model endpoint interface and its adapters (Anthropic over plain HTTP, scripted fake).
- `src/driver.ts`, `src/drivers/`: the checkpoint driver interface, its decisions and their check, and its adapters (unattended, interactive terminal, scripted).
- `src/stages/probe.ts`: one probe, a tool loop that ends with a report tool (`src/reports.ts`).
- `src/stages/recon.ts`, `triage.ts`, `iteration.ts`, `verifier.ts`, `merge.ts`, `citations.ts`: the stages; `src/semgrep.ts` reads Semgrep results back (taint rules, CWE to attack focus).
- `src/tools.ts`: `read_file`, `list_directory`, `search_code` and `semgrep_scan`, confined to the extracted archive (symlinks resolved).
- `src/sandbox.ts`, `src/toolchain.ts`: the bubblewrap runner, and the pinned tool downloads.
- `src/summary.ts`, `src/text.ts`: what the CLI prints, with model text made plain.
- `src/replay.ts`, `src/lineage.ts`: replay of a scan record, and a finding's lineage.
- `src/score.ts`: scoring against the sealed labels and the adjudication file; the only reader of the labels. `src/score-record.ts` reads a scan record into the facts scoring needs, and `src/score-format.ts` prints the report.
- `src/providers.ts`: the provider table (hosted or local, outcome rule set, whether a companion run is scored, config check, adapter), used by the config check, the caps, the CLI and scoring.
- `src/memorisation.ts`: the memorisation probe, for the labels' `memorisation` input.
- `src/record.ts`, `src/redact.ts`: the scan record (`scan.json` header, hash-chained `events.jsonl`), with keys and auth headers redacted.
- `prompts/`: prompt templates, pinned by sha256 in each scan record header.
- `configs/`: scan configurations.

## Scan record

`scan.json` pins the source state (repository, commit, diff and tree hashes, archive sha256), the harness commit (and whether the folder was dirty), each prompt template's sha256, the endpoint settings (fallback off), the price table, the ripgrep and Semgrep pins (version, download sha256, rules repository, commit, archive sha256, folders and rule-set hash), the mode, the driver and the whole frozen scan configuration.

`events.jsonl` has one event per line: `{seq, type, time, prevHash, data}`. The first event's `prevHash` is the sha256 of the `scan.json` bytes; each later one is the sha256 of the previous line. `events.head` holds the sha256 of the last line, so a change to the last event is caught too. Event types so far: `scan.started`, `probe.started`, `model.exchange` (sha256 of the normalised request, redacted request and response, normalised content, response id, serving model, stop reason, tokens, latency, cost), `tool.call` (including refusals and capped results with their reason), `containment.failure`, `probe.last-turn` (the context budget made the next turn the last), `probe.finished` (outcome: findings, no-findings, malformed, refusal, error, turn-limit or stopped), `scan.stopped`, `recon.slice`, `recon.edit`, `hypothesis`, `iteration.decision`, `iteration.stopped`, `checkpoint` (kind, driver, decision, `timeSpentMs`), `guidance`, `verifier.verdict`, `merge.decision`, `citation.check` and `scan.finished` (with `stopped`, null when the scan ran to the end, `containment` and `checkpointTimeMs`).
