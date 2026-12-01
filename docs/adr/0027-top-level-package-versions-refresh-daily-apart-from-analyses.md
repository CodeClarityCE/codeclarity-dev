# Top-level package versions refresh daily, apart from analyses

The list of available updates needs to know about a version published yesterday, but package data was only fetched during an analysis, and analyses run once unless someone schedules them. So a daily job refreshes, from the registry, the published versions of every package that is a top-level dependency of some project, while the installed versions still come from each project's current analysis. Only top-level dependencies are refreshed because only they produce available updates, which keeps the daily load to a small share of the packages an instance knows.

## Considered Options

- Require daily scheduled analyses: re-runs every plugin for every project to learn a few version numbers, and fails silently for projects nobody scheduled.
- Refresh every package in the knowledge database: most are transitive and never produce an update, so the cost grows with no use.

## Consequences

The refresh is on by default. An instance that cannot reach the registries keeps the versions from its last analyses, and the list says how old they are. Projects whose current analysis is older than the organization's freshness threshold are flagged as stale, since their installed versions may be wrong.
