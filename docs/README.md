# CodeClarity documentation

Documentation for people working on CodeClarity. To use CodeClarity, see the [user documentation](https://www.codeclarity.io/docs/intro); to install it, the [deployment guide](https://github.com/CodeClarityCE/deployment#readme).

## Contributors

Start with the [development guide](https://www.codeclarity.io/development/), which sets up the stack and explains how a change gets merged.

- [Architecture](https://www.codeclarity.io/development/architecture): the parts, and how a request becomes an analysis
- [Glossary](../GLOSSARY.md): the words the project uses, and the ones it avoids
- [Knowledge dump](knowledge-dump.md): how the vulnerability data is updated, dumped and restored
- [Restart recovery](restart-recovery.md): how analyses survive a restart or crash, and the dispatcher's reaper
- [Database pooling](database-pooling.md): pgbouncer, database roles and connection limits
- [Results gate](../scripts/results-gate/README.md): the correctness test for analyzers, and what to do when it fails

## Research

- [Vulnerability reachability](research/vulnerability-reachability.md): whether a project's code and an advisory's fix commits can tell if a vulnerable function is called

## Decisions

The [architecture decision records](adr/README.md) explain why CodeClarity is built the way it is, one decision each.

## Maintainers

- [CI and releases](maintainers/ci-and-releases.md): the central workflows, the `ci` gate, releases, Dependabot and status scripts
- [Turning on releases for a repository](maintainers/ci-release-test.md): the first-release checklist
- [Upgrade test](maintainers/upgrade-test.md): how CI checks that an upgrade keeps an instance's data
- [Accuracy benchmark](../scripts/benchmark/README.md), [API fuzzing](../scripts/api-fuzz/README.md) and [monkey runs](../scripts/monkey/README.md)
- [UI plan](maintainers/ui-plan.md): the plan for the platform's look and navigation

## AI agents

[`CLAUDE.md`](../CLAUDE.md) and [`docs/agents/`](agents/) tell coding agents how to work in this repository: the dev stack, the issue tracker and the triage labels.
