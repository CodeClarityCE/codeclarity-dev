# AI scans harness

Throwaway proof of concept harness for AI scans ([spec #476](https://github.com/CodeClarityCE/codeclarity-dev/issues/476)). It lives on the `prototype/ai-scans` branch only and is never merged. Terms (AI scan, probe, slice, attack focus, scan record, source state) are defined under "AI scans" in the root `GLOSSARY.md`.

It needs Node 26 and nothing else: Node runs the TypeScript directly, and there are no npm dependencies. This folder is outside the root pnpm workspace.

## Tests

```sh
cd ai-scans
node --test "test/**/*.test.ts"
```

Tests drive the scan module through its seam with the scripted fake endpoint (`src/endpoints/fake.ts`) and the scripted driver (`src/drivers/scripted.ts`). They never call a real model.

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

<<<<<<< HEAD

## Replay, hash chain check and lineage

```sh
node src/cli.ts replay --record <scan record folder> [--records-dir <dir>]
node src/cli.ts verify --record <scan record folder>
node src/cli.ts lineage --record <scan record folder> --finding P1-F1
```

`replay` checks the hash chain, then runs the scan module again with a replay endpoint (model responses from the record), a replay toolbox (tool results from the record, so the archive is not needed) and a replay driver (the recorded checkpoint decisions). Prompts are rendered and every deterministic step runs again. It fails, naming the event, on a broken chain, a request whose sha256 differs from the recorded `requestSha256` (for example after a prompt template edit), a tool call or checkpoint that differs, records left unused, or findings or probes that differ from `scan.finished`. It writes its own scan record, whose header has `replayOf`. Caps do not read the clock or the records folder on replay: a recorded `scan.stopped` happens again after the same number of model calls, and replay records add nothing to the hosted total.

`verify` checks the chain only. `lineage` prints a finding's chain: the event holding it, its probe, its hypothesis (when it has one), its slice (from a recon event, else the scan configuration), then the first event.
=======

## Budget and time caps

`budget` in the scan configuration sets `runCapUsd` (this run), `hostedTotalCapUsd` (all hosted scans together, $200 for the proof of concept), `probeReserveUsd` (the most one probe is expected to cost) and, optionally, `wallClockHours`. Cost is each response's usage times the pinned price table.

A probe starts only if the reserve still fits under the run cap and under the hosted total, and the wall clock has not run out. Inside a probe, the next model call is made only if a call as costly as the last one still fits. The hosted total sums the `model.exchange` costs of every hosted scan record in the records folder (local Ollama records do not count), so keep all hosted runs in one records folder. A stop is recorded as a `scan.stopped` event with its reason (`run-cap`, `hosted-total-cap` or `wall-clock-cap`), and the CLI prints the running total of spend and probes to stderr as the scan runs.

Prompt caching uses `endpoint.cacheTtl` (`1h`) on the stable prefix (tools, then system prompt); cache reads and writes are recorded per exchange. Effort is `endpoint.effort` (`high`, or `medium`).

> > > > > > > origin/prototype/ai-scans

## Layout

- `src/scan.ts`: the scan module. Scan configuration, source archive, model endpoint and checkpoint driver in; scan record out. Modes other than smoke are added by later tickets as stages behind this seam.
- `src/endpoint.ts`, `src/endpoints/`: the model endpoint interface and its adapters (Anthropic over plain HTTP, scripted fake).
- `src/driver.ts`, `src/drivers/`: the checkpoint driver interface and its adapters (unattended, scripted).
- `src/stages/probe.ts`: one probe, a tool loop that ends with `report_findings`.
- `src/tools.ts`: `read_file` and `list_directory`, confined to the extracted archive (symlinks resolved).
- `src/replay.ts`, `src/lineage.ts`: replay of a scan record, and a finding's lineage.
- `src/record.ts`, `src/redact.ts`: the scan record (`scan.json` header, hash-chained `events.jsonl`), with keys and auth headers redacted.
- `prompts/`: prompt templates, pinned by sha256 in each scan record header.
- `configs/`: scan configurations.

## Scan record

`scan.json` pins the source state (repository, commit, diff and tree hashes, archive sha256), the harness commit (and whether the folder was dirty), each prompt template's sha256, the endpoint settings (fallback off), the price table, the mode, the driver and the whole frozen scan configuration.

<<<<<<< HEAD
`events.jsonl` has one event per line: `{seq, type, time, prevHash, data}`. The first event's `prevHash` is the sha256 of the `scan.json` bytes; each later one is the sha256 of the previous line. `events.head` holds the sha256 of the last line, so a change to the last event is caught too. Event types so far: `scan.started`, `probe.started`, `model.exchange` (sha256 of the normalised request, redacted request and response, normalised content, response id, serving model, stop reason, tokens, latency, cost), `tool.call` (including refusals with their reason), `probe.finished` (outcome: findings, no-findings, malformed, refusal, error or turn-limit), `checkpoint` and `scan.finished`.
=======

`events.jsonl` has one event per line: `{seq, type, time, prevHash, data}`. The first event's `prevHash` is the sha256 of the `scan.json` bytes; each later one is the sha256 of the previous line. Event types so far: `scan.started`, `probe.started`, `model.exchange` (redacted request and response, response id, serving model, stop reason, tokens, latency, cost), `tool.call` (including refusals with their reason), `probe.finished` (outcome: findings, no-findings, malformed, refusal, error, turn-limit or stopped), `scan.stopped`, `checkpoint` and `scan.finished` (with `stopped`, null when the scan ran to the end).

> > > > > > > origin/prototype/ai-scans
