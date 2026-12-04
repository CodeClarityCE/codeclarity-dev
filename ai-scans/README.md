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
- **Iteration**: a hypothesis is strong if its likelihood is above `iteration.likelihoodThreshold`, or Semgrep has a taint-mode result on its slice whose CWE maps to its focus. The strongest `iteration.maxHypotheses` are iterated; every hypothesis gets an `iteration.decision` event saying whether and why. Each pass is a fresh probe told what earlier passes found. A hypothesis stops when the verifier accepts one of its findings, after `stopAfterPassesWithNothingNew` passes in a row add no finding in a new place (same file and focus within 10 lines is the same place), at `passMax`, or on a refusal; no rule but a refusal or a cap stops it before `passMin`. The stop is an `iteration.stopped` event.
- **Verifier**: each new finding gets one fresh-context probe (`kind: "verifier"`, `findingId`) with the same model, told to assume the finding is false; it ends with `report_verdict` (`confirmed` with a non-empty source-to-sink path, or `refuted` with the reason; a confirmation without a path is malformed). Each finding is verified once, during iteration, and gets a `verifier.verdict` event `{hypothesisId, verifier, findingId, accepted, reason, probeId, sourceToSink}`. A finding not verified (the scan stopped, or the probe ended malformed, refused or errored) is not accepted, and its reason says why.
- **Merge**: after iteration, findings in the same place (same file and focus, lines within 10) merge by rule into the earliest one; then, if more than one is left, one merge probe (`report_merges`) groups those sharing a root cause. Every merge is a `merge.decision` event `{by: "rule" | "model", keptId, mergedIds, reason, probeId}`.
- **Citation check**: each citation of each merged finding is read back through `read_file` (a recorded `tool.call` with a null `probeId`, so replay runs the check again) and flagged `missing-file`, `lines-out-of-range` or `quote-mismatch` (whitespace is ignored). The result is a `citation.check` event; flagged findings stay in the list.

The final list (`scan.finished.findings`, then the findings checkpoint) holds every merged finding: its reported fields and `id`, `probeId`, `sliceId`, plus `mergedFrom` (finding ids, itself first), `mergedProbes`, `citationFlags` (`{citation, flag, detail}`) and `verdict` (`{accepted, reason, probeId, sourceToSink}`). Only accepted findings count as found. `scan.finished.verification` gives `{merged, accepted, citationFlagged}`, so precision can be scored before and after the verifier.

Brute-force mode skips triage and iterates every attack focus on every slice, with no cap on hypotheses. Smoke mode is one slice, one focus, one pass: the shipped smoke configurations run recon with one slice kept, triage, and one pass on the strongest hypothesis (threshold 0); a smoke configuration with one given slice and an `attackFocus` skips recon and triage. A probe whose report holds only observations has the outcome `observations`; a refusal is `refusal`. Companion mode adds checkpoints, below.

## Companion mode

A configuration with `"mode": "companion"` is steered from the terminal that runs `scan` (`configs/companion-juice-shop-opus.json` and `-qwen.json` keep 2 recon slices, iterate up to 2 hypotheses for up to 2 passes). The scan stops at four checkpoints and waits for commands; `help` lists them and `show` prints the checkpoint again.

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

Suggested steps: at recon, `drop S2` and `guide slice S1 <a hint>`; at triage, `add S1 xss <reason>`; press Enter for the first pass, then `stop-all`; at the findings checkpoint, `accept` or `reject` a finding. It takes about 5 minutes of model time.

## Budget and time caps

`budget` in the scan configuration sets `runCapUsd` (this run), `hostedTotalCapUsd` (all hosted scans together, $200 for the proof of concept), `probeReserveUsd` (the most one probe is expected to cost) and, optionally, `wallClockHours`. Cost is each response's usage times the pinned price table.

A probe starts only if the reserve still fits under the run cap and under the hosted total, and the wall clock has not run out. Inside a probe, the next model call is made only if a call as costly as the last one still fits. The hosted total sums the `model.exchange` costs of every hosted scan record in the records folder (local Ollama records do not count), so keep all hosted runs in one records folder. A stop is recorded as a `scan.stopped` event with its reason (`run-cap`, `hosted-total-cap` or `wall-clock-cap`), and the CLI prints the running total of spend and probes to stderr as the scan runs.

Prompt caching uses `endpoint.cacheTtl` (`1h`) on the stable prefix (tools, then system prompt); cache reads and writes are recorded per exchange. Effort is `endpoint.effort` (`high`, or `medium`).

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
- `src/record.ts`, `src/redact.ts`: the scan record (`scan.json` header, hash-chained `events.jsonl`), with keys and auth headers redacted.
- `prompts/`: prompt templates, pinned by sha256 in each scan record header.
- `configs/`: scan configurations.

## Scan record

`scan.json` pins the source state (repository, commit, diff and tree hashes, archive sha256), the harness commit (and whether the folder was dirty), each prompt template's sha256, the endpoint settings (fallback off), the price table, the ripgrep and Semgrep pins (version, download sha256, rules repository, commit, archive sha256, folders and rule-set hash), the mode, the driver and the whole frozen scan configuration.

`events.jsonl` has one event per line: `{seq, type, time, prevHash, data}`. The first event's `prevHash` is the sha256 of the `scan.json` bytes; each later one is the sha256 of the previous line. `events.head` holds the sha256 of the last line, so a change to the last event is caught too. Event types so far: `scan.started`, `probe.started`, `model.exchange` (sha256 of the normalised request, redacted request and response, normalised content, response id, serving model, stop reason, tokens, latency, cost), `tool.call` (including refusals and capped results with their reason), `containment.failure`, `probe.finished` (outcome: findings, no-findings, malformed, refusal, error, turn-limit or stopped), `scan.stopped`, `recon.slice`, `recon.edit`, `hypothesis`, `iteration.decision`, `iteration.stopped`, `checkpoint` (kind, driver, decision, `timeSpentMs`), `guidance`, `verifier.verdict`, `merge.decision`, `citation.check` and `scan.finished` (with `stopped`, null when the scan ran to the end, `containment` and `checkpointTimeMs`).
