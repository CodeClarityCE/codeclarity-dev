---
paths:
  - "backend/**"
---

# Backend Architecture

## Core Services (`backend/services/`)

- **dispatcher** - Central message orchestrator, coordinates analysis workflows
- **downloader** - Downloads source code from Git repositories
- **knowledge** - Manages vulnerability databases (NVD, OSV, EPSS, CWE, GCVE, CISA KEV)
- **notifier** - Handles notifications
- **packageFollower** - Tracks package updates
- **ai-scan** - Runs AI scans (preview); a worker plus a no-network tools container per replica

## Analysis Plugins (`backend/plugins/`)

- **js-sbom** - JavaScript SBOM generation
- **php-sbom** - PHP SBOM generation (Composer)
- **vuln-finder** - Multi-language vulnerability detection (JS & PHP)
- **license-finder** - Multi-language license compliance (JS & PHP)
- **codeql** - Static analysis using CodeQL

## Plugin System

- Each plugin is a standalone Go binary with `main.go`
- Plugins communicate via RabbitMQ queues (`dispatcher_<plugin-name>`)
- Configuration via `config.json` files
- Results stored in PostgreSQL with UUID keys
- Stage-based execution with dependency management
- Build/run: `cd backend/plugins/<name> && make build && make up`

## Key Code Patterns

- **Knowledge DB types**: `backend/utilities/types/knowledge_db/` (osv.go, nvd.go, gcve.go)
- **Mirror pattern**: `backend/services/knowledge/src/mirrors/<source>/main.go` with `Update(db, configDB)` entry point; `Update` wraps its work in `sourcesync.RunCounted` so each source records its own outcome and its watermark moves only on full success
- **Upstream totals**: the sync returns `sourcesync.Result{Watermark, UpstreamTotal}`; set `UpstreamTotal` (`sourcesync.Total(n)` or `sourcesync.DistinctTotal(ids)`) to the records upstream offers, stored in `knowledge_source_sync.upstream_total` on success for the completeness gate. Nil keeps the recorded total. NVD asks for its current total even on incremental runs; GCVE counts the distinct records of the dump plus the catch-up after a full import or resume, and the dump's alone after a bulk fallback; KEV counts the catalog's entries on every run, since each run reads the whole catalog
- **Empty upstream**: a feed with no records must fail, not sync nothing: wrap the error with `sourcesync.ErrNoUpstreamRecords` (a total of 0 fails the same way). `sourcesync.Run` is the older form without a total
- **Persistence**: `backend/services/knowledge/src/utilities/pgsql/<source>.go` with `BatchUpdate`, `GetUUIDs`, `BatchInsert`
- **Vuln-finder pipeline**: Repository (query DB) -> Matcher (normalize versions) -> Match (range/exact/universal) -> Clean (merge sources) -> ConflictResolver -> Severity -> Output
- **JSONB queries**: Use `@>` operator with GIN index; parameterize via `json.Marshal` to avoid SQL injection
