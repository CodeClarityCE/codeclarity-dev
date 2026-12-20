# Architecture decision records

Each record states one decision, the context that led to it, the options considered and the consequences. Their titles state the decision. A new record takes the next number; a decision that replaces an older one says so in both records.

| ADR                                                                                        | Decision                                                                                            |
| ------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------- |
| [0001](0001-experiments-copy-tidy-rows.md)                                                 | Experiments copy tidy rows instead of reading live results                                          |
| [0002](0002-experiment-orchestration-in-api.md)                                            | Experiment orchestration lives in the API                                                           |
| [0003](0003-saved-analysis-is-the-submission.md)                                           | A saved analysis is the submission; publishing is best-effort                                       |
| [0004](0004-as-of-view-filters-hindsight-results.md)                                       | The as-of view filters hindsight results instead of replaying the knowledge DB                      |
| [0005](0005-fix-probes-are-sbom-only-analyses.md)                                          | Fix probes are SBOM-only analyses, not lockfile-history mining                                      |
| [0006](0006-agent-controls-dev-stack-through-a-validating-broker.md)                       | The agent runs its dev stack on a private Docker daemon behind a validating broker                  |
| [0007](0007-published-results-are-frozen.md)                                               | Published experiment results are frozen                                                             |
| [0008](0008-platform-takes-identity-from-landing-page.md)                                  | The platform takes its visual identity from the landing page                                        |
| [0009](0009-ci-on-github-actions-via-central-reusable-workflows.md)                        | CI runs on GitHub Actions through central reusable workflows                                        |
| [0010](0010-keep-all-knowledge-sources-and-retire-records.md)                              | Keep every knowledge source independent and retire records instead of deleting them                 |
| [0011](0011-setup-is-compose-jobs-and-production-installs-from-a-released-compose-file.md) | Setup is Compose jobs, and production installs from a released Compose file                         |
| [0012](0012-lean-by-default-on-a-reference-machine.md)                                     | Lean by default, sized for a reference machine                                                      |
| [0013](0013-contradicted-source-matches-are-hidden-not-dropped.md)                         | Contradicted source matches are hidden by default, not dropped                                      |
| [0014](0014-fixtures-are-stored-renamed.md)                                                | Fixtures are stored renamed so GitHub does not scan them                                            |
| [0015](0015-vulnerability-instances-are-stored-as-rows.md)                                 | Vulnerability instances are stored as rows                                                          |
| [0016](0016-a-ticket-tracks-one-remediation.md)                                            | A ticket tracks one remediation, not one vulnerability                                              |
| [0017](0017-ui-behaviour-is-tested-in-playwright-against-checked-mocks.md)                 | UI behaviour is tested in Playwright against checked mocks; the real stack runs outside the PR gate |
| [0018](0018-beta-starts-from-a-squashed-migration-baseline.md)                             | Beta starts from a squashed migration baseline that only the last alpha upgrades to                 |
| [0019](0019-no-telemetry-operators-attach-a-support-bundle.md)                             | No telemetry; operators attach a support bundle to bug reports                                      |
| [0020](0020-keep-submodules-and-test-same-named-branches-together.md)                      | Keep the submodules, and test same-named branches across them together                              |
| [0021](0021-a-results-gate-is-the-correctness-test-for-analyzers.md)                       | A results gate, read through the API, is the correctness test for analyzers                         |
| [0022](0022-the-scheduler-creates-scheduled-analyses-in-the-database.md)                   | The scheduler creates scheduled analyses in the database, not through the API                       |
| [0023](0023-sbom-dependents-wait-for-the-package-import.md)                                | Plugins that depend on an SBOM wait for its recorded package import                                 |
| [0024](0024-vuln-finder-reads-version-data-as-the-source-spec-says.md)                     | The vulnerability finder reads version data as each source's own spec says                          |
| [0025](0025-web-sign-ins-live-in-httponly-cookies.md)                                      | Web sign-ins live in HttpOnly cookies, and only Organization tokens are bearers                     |
| [0026](0026-update-work-is-tracked-with-holds-not-tickets.md)                              | Update work is tracked with holds, not tickets                                                      |
| [0027](0027-top-level-package-versions-refresh-daily-apart-from-analyses.md)               | Top-level package versions refresh daily, apart from analyses                                       |
| [0028](0028-exceptions-replace-vulnerability-policies-and-apply-at-read-time.md)           | Exceptions replace vulnerability policies and apply at read time                                    |
| [0029](0029-the-mcp-server-is-a-read-only-client-of-the-api.md)                            | The MCP server is a read-only client of the API, run by the assistant's host                        |
