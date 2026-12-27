# CodeClarity

CodeClarity analyses software projects for vulnerable and non-compliant dependencies, one project at a time, and runs experiments that measure exposure across whole cohorts of projects.

## Language

### Instances

**Instance**:
One running deployment of CodeClarity, with its own users, knowledge database and installed plugins.
_Avoid_: Installation, server, environment

**Operator**:
Whoever installs, upgrades and administers an instance; distinct from a user, who runs analyses on it, and from a developer, who works on CodeClarity's code.
_Avoid_: Admin (that is a role a user holds), sysadmin, maintainer

**Reference machine**:
The smallest machine an instance is designed and tested to run on with its default components: a Raspberry Pi 5 with 8 GB of memory and an SSD.
_Avoid_: Minimum requirements, low-end hardware, small server

**Optional component**:
A part of an instance that is off unless the operator turns it on, such as CodeQL or monitoring.
_Avoid_: Add-on, extra, plugin (a plugin is one kind of component, optional or not)

**Plugin**:
A component an instance installs that does one step of an analysis, such as producing an SBOM or finding vulnerabilities. An analyzer chooses which plugins an analysis runs, and in which stage.
_Avoid_: Scanner, module, analyzer (an analyzer is the ordered set of plugin stages)

**Service**:
A long-running component that does platform work outside any single step of an analysis, such as fetching a project's source, running a package import or updating the knowledge database. No analyzer chooses a service.
_Avoid_: Plugin (a plugin does one step), daemon, microservice (informally fine)

**Utility**:
Shared code that services and plugins build on; it never runs on its own.
_Avoid_: Library (informally fine), helper, common code

**Preview feature**:
A feature outside the stability promise of a release: its behaviour and the data it keeps may change between releases. Being a preview feature says nothing about whether it is on by default.
_Avoid_: Experimental feature (an experiment is a domain concept), beta feature, labs

**Audit log**:
An organization's record of who did what in it, such as creating a project or starting an analysis, written by the server when the action happens.
_Avoid_: Activity log, user logs, event log

**Organization token**:
A secret an organization's admin issues so a pipeline can act in that organization without a user's password; it has a scope and an expiry, can be revoked, and outlives the member who issued it.
_Avoid_: API key, personal access token (it belongs to no person), integration token (that is a credential CodeClarity holds for GitHub, GitLab or ClickUp)

**MCP server**:
The program an AI assistant's host starts to read one organization's results through the API, with an Organization token of scope `read`; it only reads, and is not part of an instance.
_Avoid_: AI integration, assistant plugin (it is not a plugin of an instance)

**Sign-in**:
One password login of a user and the tokens it hands out: a 15-minute access token, and a refresh token that works once and is replaced on every refresh. The browser holds both where no page script can read them, and accepts them only on requests from CodeClarity's own pages. All the refresh tokens of one sign-in form its family, which lasts 7 days from the login. Presenting a spent refresh token again ends the whole sign-in, so the web app lets only one tab refresh at a time and the other tabs use the sign-in it renewed. Signing out ends one sign-in, and the user's other tabs follow it. Changing the password ends all of the user's sign-ins and starts a fresh one for the caller; a password reset ends them all.
_Avoid_: Session (except for the web app's local state), login (the act, not what it creates)

**Error report**:
A failure the web app sends to the server for operators to diagnose; it is not shown to users and is not part of the audit log.
_Avoid_: Frontend log, client log

### Analysis

**Analysis**:
One run of an analyzer over one project at one ref (branch, tag or commit).
_Avoid_: Scan (except informally), job

**Analyzer**:
A named, ordered set of plugin stages that an analysis executes.
_Avoid_: Pipeline, workflow

**Package import**:
The package follower's fetch of the packages an SBOM lists (their versions and licences) from their registry into the knowledge database, during an analysis. A plugin that depends on an SBOM starts only once that SBOM's package import is recorded as done.
_Avoid_: Updating the DB (`updating_db` only shows an import is running), package data (that is what a knowledge source holds about a vulnerability)

**Submission**:
Handing an analysis to the platform to run. An analysis counts as submitted once it is recorded, even if the platform has not picked it up yet; it is then picked up later.
_Avoid_: Dispatch (the dispatcher's own step), enqueue

**Current analysis**:
A project's latest successful analysis of its default branch. A vulnerability is present in a project when its current analysis has a vulnerability instance of it.
_Avoid_: Latest scan, last analysis (which may have failed or be on another branch)

**Top-level dependency**:
A dependency the project declares itself, through which a vulnerable package is installed. A package installed through several of them has several top-level dependencies, each with its own path down to it.
_Avoid_: Root dependency, parent (that is only the next step on a path)

**Remediation**:
One change to one project that resolves one or more of its vulnerability instances, usually upgrading a top-level dependency or forcing a package to a fixed version.
_Avoid_: Fix (that is the event ending an exposure), patch

**Ticket**:
The tracked work for one remediation in one project, listing every vulnerability instance it resolves. It belongs to the project and is deleted with it, but it outlives the analysis that found it.
_Avoid_: Issue (that is the external tracker's item), task

**Service level target**:
The number of days an organization allows for resolving a ticket of a given severity, which sets the ticket's default due date.
_Avoid_: SLA (informally fine), deadline

**Exception**:
A recorded decision that a vulnerability needs no remediation in one project or in every project of the organization, optionally for one package or installed version, with a kind (not affected, false positive or accepted risk), a statement, an author and an expiry. The vulnerability instances it matches are excepted: they leave counts, Fix next and remediations at once, without re-analysing, and stay visible on request. An ended exception is kept.
_Avoid_: Suppression, ignore, waiver, allow-list, vulnerability policy (retired)

**VEX document**:
A project's statement, for its current analysis, of whether each vulnerability affects it and why not.
_Avoid_: Advisory (that is the source's record of the vulnerability), SBOM (which lists components only)

### Updates

**Available update**:
A published version of a top-level dependency newer than the one a project's current analysis resolves. It is a remediation as well only when it resolves vulnerability instances.
_Avoid_: Remediation (for an update that resolves no vulnerability), outdated dependency, upgrade ticket

**Minimum release age**:
How many days a version must have been published before an update to it can be taken; two by default for an organization, which a project may override. Until then the update is too new; after it, the update is eligible. It does not apply to remediations.
_Avoid_: Cooldown, delay

**Update group**:
A named set of packages an organization updates together, such as eslint and its plugins, chosen by package name patterns. A package belongs to at most one update group.
_Avoid_: Related packages, bundle

**Hold**:
A recorded decision not to take an update of a package or update group, in one project or in every project of the organization, with a reason and optionally a link to an external issue. Its bound is the held version, the held major line, or a date; the hold lasts until a version beyond the bound is published, the date passes, or someone lifts it. An update group is held as a whole.
_Avoid_: Blocked tag, ignore, won't fix (that is a ticket status), exception (that is about vulnerabilities, not updates)

**Impact level**:
How likely an available update is to change the product: low, review or high, from whether the dependency ships to production, the size of the version jump, and what the new version changes in licences, install scripts, transitive packages and vulnerabilities.
_Avoid_: Risk score, breaking (which only says the major version changes)

**Source changes**:
What changed in a package's repository between the commits two of its versions were published from.
_Avoid_: GitHub diff (the repository may be elsewhere), changelog (the author's summary of them)

**Published changes**:
What changed between two versions of a package as the registry serves them, which can include files the repository does not have.
_Avoid_: Package diff, tarball diff

### Experiments

**Dataset**:
A named, immutable cohort of repositories ranked by GitHub stars, frozen once built so the same cohort can be referred to later.
_Avoid_: Sample, corpus, study

**Dataset entry**:
One repository of a dataset, at its star rank.
_Avoid_: Sample row, candidate

**Experiment**:
A named, one-shot run of one analyzer over every snapshot of every entry of one dataset, whose configuration (including the snapshot grid) is frozen at creation. Running again later means creating a new experiment.
_Avoid_: Study, campaign, batch

**Snapshot grid**:
The calendar dates an experiment looks back over (a fixed interval and count, shared by every entry), plus HEAD as the last snapshot.
_Avoid_: Timeline, history

**Snapshot**:
One dataset entry at one grid date, pinned to the last default-branch commit on or before that date. Two snapshots that pin the same commit share one analysis. A snapshot from before the entry had a lockfile is observed as empty, not a gap.
_Avoid_: Point, timepoint, version

**Experiment run**:
The outcome of an experiment for one snapshot: the analysis it produced (if any), and whether it ended done, failed or skipped, and why.
_Avoid_: Manifest row, job, attempt

**Vulnerability instance**:
One (vulnerability, affected dependency, workspace) finding within one analysis. A project's load is its count of vulnerability instances.
_Avoid_: Vulnerability (when counting), finding

**Exposure**:
The span during which one (dataset entry, vulnerability, affected package) is present, in any workspace at any vulnerable version, across consecutive snapshots. A bump that stays within vulnerable versions continues the exposure; a failed snapshot leaves a gap without ending it; a return after a fix starts a new exposure (a reintroduction). An exposure still present at HEAD is open.
_Avoid_: Vulnerability lifetime, residence (that is a measure of an exposure)

**Fix**:
The event that ends an exposure, dated to the commit after which no vulnerable version of the package remains.
_Avoid_: Remediation event, patch

**Introduction**:
The event that starts an exposure, dated to the commit at which a vulnerable version of the package first appears. An exposure already present at the first grid date has no introduction, only a start before the grid.
_Avoid_: Onset, adoption

**Dating precision**:
How exactly a fix or introduction is dated: to a commit (a fix probe located it) or to a snapshot interval (probing failed, was ambiguous or ran out of budget).
_Avoid_: Resolution (taken by dependency resolution)

**Fix kind**:
How a fix happened: upgraded (the package still resolves, at safe versions), removed directly (the project dropped it) or removed transitively (it left because a parent package changed).
_Avoid_: Fix type

**Fix probe**:
An SBOM-only analysis of a commit between two snapshots, used to locate the commit of a fix. A fix probe is not an experiment run.
_Avoid_: Bisect run, mining

**Analysis budget**:
An optional cap on the analyses one experiment may submit. Once spent, no further fix probes run; snapshots are never cut.
_Avoid_: Quota, limit

**Hindsight view**:
Reading a snapshot with every vulnerability known today, so it shows exposure that was latent at the time.
_Avoid_: Current view

**As-of view**:
Reading a snapshot with only the vulnerabilities published on or before its grid date, approximating what could have been known then.
_Avoid_: Historical knowledge, time travel

**Published results**:
The results of a finished experiment frozen under a metric version so they can be cited. Corrected metrics produce a new version; earlier versions remain.
_Avoid_: Release, final results

**Figure**:
A named, saved definition of one visual over one experiment's results: what it measures, how it is grouped and filtered, and how it is styled. It is the definition, not the image exported from it.
_Avoid_: Chart, plot, graph (for the saved definition)

### Knowledge

**Knowledge source**:
An external body of vulnerability or weakness data mirrored separately into the knowledge database, such as OSV, NVD or GCVE.
_Avoid_: Dataset (that is a repository cohort), feed

**Source origin**:
The upstream authority a knowledge source's data derives from. Knowledge sources sharing an origin do not corroborate each other.
_Avoid_: Provider

**ADP enrichment**:
Data that an Authorized Data Publisher other than the CNA adds to a CVE record, such as CISA's SSVC decision points or extra affected products. It is part of the CVE record, not a separate knowledge source.
_Avoid_: Vulnrichment (that is CISA's program name), enrichment (too broad)

**Source watermark**:
The point up to which a knowledge source is known to be completely synchronized.
_Avoid_: Cursor, last update

**Canonical vulnerability**:
The single identity of a vulnerability, linking every alias it has across knowledge sources.
_Avoid_: CVE (when the identity may have none), vuln ID

**Source match**:
One knowledge source's claim that a canonical vulnerability affects a dependency version, kept whether or not that source is chosen for display.
_Avoid_: Conflict, pair

**All-versions match**:
A source match resting on a record that says every version of the package is affected, with no version bounds, such as an OSV range from "0" that never closes or a CVE record whose default status is affected (ADR 0024).
_Avoid_: Universal match, wildcard match

**Source verdict**:
What one knowledge source said about one vulnerability instance when it was checked: it matched, its record excludes the version, its record is retired, its record names another product, it has no package data (its record names no package, or no version range or version that can be read), it has no record, or it was stale or failed.
_Avoid_: Reason, source comparison

**Contradicted source match**:
A source match that a source verdict from a different source origin denies, because that source's record for the same canonical vulnerability excludes the installed version, is retired for that package, or names a different package in the same ecosystem. A name counts in an ecosystem when its record says so: an OSV package's ecosystem, or the ecosystem an NVD CPE's target software implies (node.js is npm, php is Packagist); a GCVE name gives none, so it never contradicts.
_Avoid_: Veto, false positive (that is a judgement against ground truth)

**Uncorroborated vulnerability instance**:
A vulnerability instance matched by sources of one source origin only, while no source of another origin holds package data for it. A source holds package data when its verdict is matched, version excluded, retired or names another product; no package data, no record and stale or failed say nothing about the package. Analyses without source verdicts are never labelled uncorroborated.
_Avoid_: Match uncertain, possibly incorrect

**Reachability verdict**:
Whether a project's own code can call a vulnerable function of an affected dependency, directly or through other dependencies: reachable, not reachable or unknown. It labels a vulnerability instance and never removes it from the load.
_Avoid_: Affected (version matching already decides that), exploitable (that also depends on configuration and input), false positive

**Fix commit**:
A commit in a dependency's repository that an advisory names as removing the vulnerability.
_Avoid_: Patch, fix (that is the event ending an exposure in a project)

**Vulnerable function**:
A function in a dependency whose call can trigger a vulnerability, each one recorded with where it came from: taken from a fix commit, proposed by a language model, or curated. It need not be one the fix commit changed.
_Avoid_: Changed function (a fix commit also changes tests and unrelated code), vulnerable symbol, patched function

**Accuracy benchmark**:
A fixed set of projects pinned to commits and to one knowledge dump, with an adjudicated verdict for every (canonical vulnerability, package, version), used to measure precision and recall.
_Avoid_: Ground truth (that is its verdicts), test suite

**Results gate**:
The CI check that analyses fixture projects on the accuracy benchmark's pinned knowledge dump and recorded registry rows, and fails when any finding the API shows appeared or disappeared against the **expected results** checked into the umbrella. It says that results changed, not whether they are right (ADR 0021).
_Avoid_: Snapshot test, accuracy benchmark (that judges results against verdicts)

**Winning source**:
The knowledge source whose data is displayed for a vulnerability instance when several source matches exist.
_Avoid_: Primary source, truth

**Retired record**:
A knowledge record its source no longer asserts because it was rejected, withdrawn or removed, kept with the reason and date.
_Avoid_: Deleted record

**Known exploited vulnerability**:
A vulnerability that a knowledge source lists as exploited in the wild, such as the CISA KEV catalog.
_Avoid_: Exploitable (that is a likelihood, like EPSS), weaponized

**Malicious package advisory**:
A statement that a package or version is intentionally harmful, as opposed to carrying a vulnerability.
_Avoid_: Vulnerability, MAL

**Knowledge dump**:
The published `knowledge` and `config` database files every new install restores, made only after the completeness gate passes.
_Avoid_: Snapshot (that is a dated restore), backup

**Dump manifest**:
The file next to a knowledge dump that records what it holds and the SHA-256 of every file a restore must verify.
_Avoid_: Metadata, index

### AI scans

**AI scan**:
One hunt by a language model for new vulnerabilities in a project's own code, over one target with one frozen scan configuration, which a user can steer as it runs.
_Avoid_: AI analysis (an analysis runs an analyzer), lab, audit (that is the audit log), LLM scan

**Pass**:
One round of probes over the hypotheses an AI scan has chosen to iterate on; a scan repeats passes because a finding can appear in only one of them.
_Avoid_: Iteration, run, attempt

**Probe**:
One model run within an AI scan, such as the triage of one slice, one try at one hypothesis, or the verification of one finding.
_Avoid_: Call, request, query, job

**Slice**:
A part of an AI scan's target that one probe reads first, such as an entry point and the code it reaches.
_Avoid_: Chunk, partition, shard

**Attack focus**:
The kind of vulnerability a probe or hypothesis is about, from a fixed catalog of bug classes, or none when it hunts for any.
_Avoid_: Bug class, rule, check

**Hypothesis**:
A suspected vulnerability in one slice, with an attack focus and a reason, that can earn repeated probes.
_Avoid_: Lead, candidate, suspicion (a finding is what a probe reports)

**Guidance**:
What a user tells an AI scan while it runs, attached to a slice, hypothesis or finding; unlike the scan configuration, it is not frozen at the start.
_Avoid_: Hint, feedback, instruction

**Scan configuration**:
Everything that decides what an AI scan does, frozen when it starts: target, source state, model and endpoint, parameters, prompts, attack focus catalog and iteration limits.
_Avoid_: Settings, profile, preset

**Scan record**:
Everything one AI scan recorded, in order and unaltered: its scan configuration, source state, every probe as sent and received, every user action and every result, enough to replay the scan and reach the same findings. It holds the project's source, so only organization ADMINs can download it, and it expires with its source archive after the retention period while the scan's findings and decisions stay.
_Avoid_: Audit log (that is an organization's record of who did what), trace, transcript

**Hosted endpoint consent**:
An organization ADMIN's recorded agreement to send the organization's source code to a hosted model provider through one endpoint, given after a screen that says what is sent, to whom and for how long. It covers that endpoint's provider, model and base URL under one version of the consent text; changing any of them, or a material change to the text, needs it again. Withdrawing it disables the endpoint and stops its scans, but cannot recall code already sent.
_Avoid_: Agreement, opt-in, acknowledgement

**Source state**:
The exact code an AI scan read: a commit, plus any diff on top of it.
_Avoid_: Version, snapshot (that is a point in an experiment's grid)

**AI scan finding**:
One vulnerability an AI scan reports in a project's own code, at a file and line range, after merging, with the verifier's verdict. "Finding" is fine as the short form on AI scan pages.
_Avoid_: Vulnerability instance (that is a known vulnerability in a dependency), issue, alert

**Finding review**:
A person's call on an AI scan finding: Unreviewed, Confirmed, False positive, Accepted risk until an expiry, or Fixed; each change keeps its author, time and statement, and a later scan's same finding takes the earlier review, except that one marked Fixed and found again goes back to Unreviewed.
_Avoid_: Exception (that applies to vulnerability instances), triage, dismissal
