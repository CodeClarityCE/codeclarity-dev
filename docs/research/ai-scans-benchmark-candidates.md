# Which known vulnerabilities in first-party JS/TS and PHP code could benchmark AI scans?

Research note, 4 December 2026. It asks which sets of known, real vulnerabilities in a project's own JavaScript, TypeScript and PHP code (not its dependencies) could serve as the benchmark for [AI scans](../../GLOSSARY.md): one language-model hunt for new vulnerabilities over one target with a frozen scan configuration, made of passes. For each candidate it records size per language, whether the vulnerable commit can be checked out and the vulnerable lines located, licence, and the risk that the models were trained on the fix.

## Answer

**No ready-made set fits. Build a small one from fresh GitHub advisories, and keep two older sets as controls.**

- **Main set: post-cutoff advisories, curated by hand.** Reviewed GitHub advisories for npm and Composer packages, published after both models' training cutoffs, that link a fix commit in an application repository. Check out the fix commit's parent, take the lines the fix changes as the starting point, and confirm the vulnerable lines by hand. The sandbox mirror's advisory API lists 1,232 npm and 406 Composer reviewed advisories published since 1 July 2026 with a commit link, so 20 to 30 per language is easy to find [1]. This is the method VulnGym used to stay clean of training data [2].
- **Contaminated control: the OpenSSF CVE Benchmark.** 223 JS/TS CVEs, each with a pre-patch commit, a post-patch commit and the vulnerable file and line [3]. All are from 2016 to 2021, so every current model has probably seen the fixes. A big score gap between this set and the main set is a sign of memorisation.
- **Smoke tests, not evidence: OWASP Juice Shop and DVWA.** Juice Shop marks 42 vulnerable lines for 40 of its challenges [4], DVWA has PHP pages at four security levels [5]. Their solutions are all over the web, so they show the harness works and say nothing about a model.
- **Not usable as they stand:** MegaVul, PrimeVul and DiverseVul hold no JS/TS or PHP at all [6][7][8]. CVEfixes, MoreFixes and CrossVul cover every language but stop before current cutoffs or label noisily [9][10][11][15]. OWASP Benchmark has only Java and Python [12]. No public, line-labelled PHP set from real CVEs was found.

## Candidates

| Candidate                        | JS/TS                                 | PHP                                 | Checkout and lines                                         | Licence                          | Contamination                                  |
| -------------------------------- | ------------------------------------- | ----------------------------------- | ---------------------------------------------------------- | -------------------------------- | ---------------------------------------------- |
| GitHub advisories, post-cutoff   | 1,232 with a commit since 1 July 2026 | 406 with a commit since 1 July 2026 | yes via fix commit's parent; lines by hand                 | CC BY 4.0 (data) [13]            | **low** if published after cutoff              |
| OpenSSF CVE Benchmark            | 223 CVEs, 186 repos                   | none                                | **yes**: commits and file:line per CVE                     | MIT                              | high: 2016 to 2021                             |
| VulnGym                          | not stated                            | not stated                          | line-level annotations; no dataset link found              | not stated                       | low for models before Nov 2025; high for later |
| JsVul (2026)                     | 2,039 vulnerable functions            | none                                | function pairs from fix commits; heuristic labels          | CC BY 4.0 data, GPL-3.0 code     | high: built from older sets                    |
| ArenaJS / SecJS                  | 1,437 projects; 237 denoised          | none                                | pre- and post-patch commits; function by diff heuristic    | Apache-2.0 repo                  | high: no time split                            |
| SecBench.js                      | 600 npm package vulnerabilities       | none                                | package version plus fix commit, sink location, exploit    | no licence file found            | high: older advisories                         |
| CVEfixes v1.0.8                  | language field unreliable             | yes, count unverified               | commits yes; method-level diff                             | MIT code, CC BY 4.0 data         | high: ends 23 July 2024                        |
| MoreFixes v4                     | not broken down                       | not broken down                     | commits and patches                                        | CC BY 4.0                        | high: ends 2 June 2026                         |
| CrossVul                         | yes, count unverified                 | yes, count unverified               | files before and after fix only                            | CC BY 4.0                        | high: 2021                                     |
| CVE-Bench                        | not checked                           | many (WordPress plugins and others) | release archives, no commits or lines                      | Apache-2.0                       | medium: exploits withheld                      |
| OWASP Juice Shop                 | 40 coding challenges, 42 marked lines | none                                | **yes**: `vuln-code-snippet` markers in source             | MIT                              | very high: answers in repo                     |
| DVWA                             | none                                  | 19 modules at 4 levels              | yes; no line markers; "impossible" level is a safe control | GPL-3.0                          | very high                                      |
| OWASP Mutillidae II              | none                                  | yes, count not checked              | no line markers                                            | GPL-3.0                          | very high                                      |
| NIST SARD PHP Vulnerability Test | none                                  | 42,212 generated cases              | yes: each file labelled good or bad                        | not stated                       | medium; tiny synthetic files, not projects     |
| MegaVul, PrimeVul, DiverseVul    | none                                  | none                                | n/a                                                        | GPL-3.0, MIT, not stated         | n/a                                            |
| OWASP Benchmark                  | none                                  | none                                | n/a (Java, Python)                                         | GPL-2.0 (Java), GPL-3.0 (Python) | n/a                                            |

## Details

### Fix-commit datasets

- **OpenSSF CVE Benchmark.** 223 CVE files in `CVEs/`, each with `prePatch.commit`, `postPatch.commit` and `weaknesses[].location` (file and line); all 223 have at least one location, almost all in `.js` files and 12 in `.ts` [3]. Published 2016 (2), 2017 (47), 2018 (69), 2019 (60), 2020 (42) and 2021 (3). Most of its 186 repositories are npm libraries (axios, node-postgres, adm-zip) rather than applications. Last push March 2024. Counts are from a clone of the repository on 4 December 2026.
- **CVEfixes.** v1.0.8 covers 11,873 CVEs, 12,107 fix commits and 4,249 projects up to 23 July 2024; code MIT, data CC BY 4.0 [9]. One study cut 174,928 JavaScript function samples and 28,257 PHP samples from it [14], but the JsVul authors found its `programming_language` field often wrong, classing C++, Java or Go files as JavaScript and the reverse [15].
- **MoreFixes.** v4, 20 June 2026: 43,357 CVEs, 9,972 repositories, 47,616 commits, CVEs up to 2 June 2026, CC BY 4.0 [10]. It describes itself as language independent and gives no per-language count. It is a good mining source for fixes but all of it predates a June 2026 cutoff.
- **CrossVul.** Files before and after a CVE fix in more than 40 languages, CC BY 4.0, version 2.0 from May 2021 [11]. RealVul drew 180 PHP projects from it for XSS and SQL injection [16].
- **JsVul.** Function-level JS/TS pairs from seven sources (CrossVul, CVEfixes, a JS vulnerability dataset, the OpenSSF benchmark, SecBench.js, OSV and NVD): 1,960 commits and 2,039 vulnerable functions, with 1,342 matched pairs; labels are heuristic [15].
- **MegaVul** covers C/C++ (8,476 CVEs) and Java (775) [6]; **PrimeVul** about 7k vulnerable C/C++ functions [7]; **DiverseVul** 7,514 C/C++ commits from 797 projects [8]. None has JS/TS or PHP.

### LLM benchmarks for JS/TS

- **ArenaJS** (December 2025): 1,437 real GitHub projects from NVD and Mend.io, scored at project and function level; vulnerable functions come from a diff heuristic, and only 237 entries survive denoising. It has noise, obfuscation and prompt-injection variants. The authors name training contamination as a residual risk and leave time splits to future work [17].
- **SecBench.js**: 600 npm package vulnerabilities in five classes (prototype pollution 192, path traversal 169, command injection 101, ReDoS 98, code injection 40), each with a Jest exploit, fix commit and sink location [18]. No licence file in the repository.
- **Snyk VulnBench JS 1.0** (June 2026): 10 JS fixture projects. Its useful finding for AI scans is about passes: of 161 unique findings outside the reference set, 80 appeared in only one of five identical runs [19]. No dataset was released.
- **VulnGym** (2026): 184 GitHub advisories and 408 entries across 23 repositories with more than 10,000 stars, annotated with line-level entry points and traces. It chose advisories "published after the training cutoff of LLM, from November 2025 to April 2026" [2]. No dataset link or language breakdown in the paper.

### PHP

- **No curated real-CVE set with vulnerable lines was found.** PHPVD (26,614 PHP files from 2020 to 2025 CVEs) labels files, not lines, and is available only on request [20]. RealVul's PHP samples are labelled by hand but not released [16].
- **CVE-Bench** has 40 critical CVEs for exploitation agents; many targets are PHP (WordPress plugins such as Fluent Forms, Tutor LMS and Contact Form 7, plus froxlor and small PHP apps) shipped as release archives, not git commits [21]. It withholds some exploits to limit contamination.
- **NIST SARD PHP Vulnerability Test Suite**: 42,212 generated test cases, each labelled good or bad, covering XSS, SQL injection, URL redirection and more [22]. Each case is one small file, so it tests the model's reading of a sink, not a hunt across a project.

### Deliberately vulnerable apps

- **OWASP Juice Shop** (v20.5.0, MIT): 118 challenges; 40 of them are coding challenges whose code is bracketed by `vuln-code-snippet start` comments with 42 `vuln-line` markers in 20 files [4]. `data/static/codefixes/` ships the fix options and explanations for 37 of them, so the answers sit in the repository.
- **DVWA** (GPL-3.0): 19 vulnerability modules, each with `low`, `medium`, `high` and `impossible` PHP pages [5]. The `impossible` page is a ready safe control.
- **OWASP Mutillidae II** (GPL-3.0) and **OWASP NodeGoat** (Apache-2.0) exist in the mirror; neither marks vulnerable lines.
- **OWASP Benchmark** covers Java and Python only [12].

## Contamination and how to reduce it

- **Old CVEs are likely in training data.** Every candidate above except a fresh advisory set ends before June 2026. PrimeVul showed what leakage does: a 7B model scored 68.26% F1 on BigVul and 3.09% on PrimeVul, which de-duplicates and splits by date [7].
- **Publish date after the cutoff.** VulnGym and JavaVulBench split by CVE publication date and audit each model for memorisation [2][23]. The cutoff to use is the later of the two models' cutoffs; for the frontier model in this session that is June 2026.
- **Check the fix commit date too.** A fix often lands publicly before its advisory, so drop advisories whose fix commit predates the cutoff.
- **The vulnerable code being known is fine.** Real AI scans run on public code a model may have read; what must be unseen is the fix and the write-up.
- **Use a contaminated control.** Run the same scan configuration on the OpenSSF set and on the fresh set. Similar recall suggests the score is not memory.
- **Keep the set private until the verdict.** CVE-Bench withholds exploits for this reason [21]; the adjudicated list can be published with the verdict.

## Limits of this note

- **Advisory counts come from the sandbox mirror's `/advisories` API** on 4 December 2026 (reviewed only, published on or after 1 July 2026, at least one `github.com/.../commit/` reference). The real GitHub may differ. High and critical among them: 657 npm and 185 Composer. The most frequent packages include application repositories (n8n, Ghost, Flowise, Budibase on npm; Grav, Craft CMS, Snipe-IT, Kimai, Mautic on Composer) as well as libraries.
- **Per-language counts for CVEfixes, MoreFixes and CrossVul were not verified**: none publishes them, and the dumps were not downloaded.
- **Repository checks were in the mirror.** OpenSSF, CVEfixes, Juice Shop, DVWA, PrimeVul, DiverseVul, CVE-Bench, MoreFixes, Mutillidae, NodeGoat, SecBench.js, JsVul and ArenaJS repositories exist there. `Hustcw/MegaVul` returned 404; the README read was `Icyrockton/MegaVul` on github.com. bWAPP was not found and is left out.

## What this means for the next tickets

- **Choosing the benchmark (#472):** the main set has to be built, not downloaded: about 20 to 30 post-cutoff advisories per language, in application repositories, each with fix commit, parent commit, vulnerable lines and CWE adjudicated by hand. PHP needs the most work because no labelled set exists to start from.
- **The bar (#474):** state it on the fresh set only, per language. Juice Shop, DVWA and OpenSSF results are controls and should not count toward it. Findings outside the known vulnerabilities need their own adjudication, since some may be real; and single-pass recall will vary, so the bar should say how many passes it assumes.

## References

1. GitHub REST API, global security advisories, queried in the sandbox mirror on 4 December 2026. <https://docs.github.com/en/rest/security-advisories/global-advisories>
2. _VulnGym: Benchmarking Coding Agents for Repository-Level Vulnerability Detection._ 2026. <https://arxiv.org/abs/2608.02001>
3. OpenSSF CVE Benchmark. <https://github.com/ossf-cve-benchmark/ossf-cve-benchmark>
4. OWASP Juice Shop, commit `bbcf269` (28 November 2026), `data/static/challenges.yml`, `data/static/codefixes/`. <https://github.com/juice-shop/juice-shop>
5. DVWA, `vulnerabilities/`. <https://github.com/digininja/DVWA>
6. MegaVul statistics. <https://github.com/Icyrockton/MegaVul>
7. Ding et al. _Vulnerability Detection with Code Language Models: How Far Are We?_ (PrimeVul). <https://arxiv.org/abs/2403.18624>, <https://github.com/DLVulDet/PrimeVul>
8. Chen et al. _DiverseVul: A New Vulnerable Source Code Dataset for Deep Learning Based Vulnerability Detection._ RAID 2023. <https://arxiv.org/abs/2304.00409>
9. Bhandari, Naseer, Moonen. _CVEfixes._ PROMISE 2021. <https://arxiv.org/abs/2107.08760>, <https://github.com/secureIT-project/CVEfixes>
10. Akhoundali et al. _MoreFixes._ PROMISE 2024; v4 on Zenodo. <https://zenodo.org/records/20776007>, <https://github.com/JafarAkhondali/Morefixes>
11. Nikitopoulos et al. _CrossVul: A Cross-Language Vulnerability Dataset with Commit Data._ ESEC/FSE 2021. <https://zenodo.org/records/4734050>
12. OWASP Benchmark project. <https://owasp.org/www-project-benchmark/>
13. GitHub Advisory Database (CC BY 4.0). <https://github.com/github/advisory-database>
14. Al Atiiq, Gehrmann, Dahlén. _Vulnerability Detection in Popular Programming Languages with Language Models._ 2024. <https://arxiv.org/abs/2412.15905>
15. Viszkok, Hegedűs. _A Function-level Dataset of Vulnerable and Fixed Source Code in JavaScript and TypeScript._ 2026. <https://arxiv.org/abs/2609.38012>, <https://github.com/jsvul/jsvul>
16. _RealVul: Can We Detect Vulnerabilities in Web Applications with LLM?_ 2024. <https://arxiv.org/abs/2410.07573>
17. _Large Language Models Cannot Reliably Detect Vulnerabilities in JavaScript_ (ArenaJS). 2025. <https://arxiv.org/abs/2512.01255>, <https://github.com/SecJS-Vuln-Benchmark/SecJS-Benchmark>
18. SecBench.js. <https://github.com/cristianstaicu/SecBench.js>
19. Tal et al. _Snyk VulnBench JS 1.0: Can LLMs Find the Same Bugs Twice?_ 2026. <https://arxiv.org/abs/2606.15762>
20. _AutoVulnPHP: LLM-Powered Two-Stage PHP Vulnerability Detection._ 2026. <https://arxiv.org/abs/2601.06177>
21. Zhu et al. _CVE-Bench: A Benchmark for AI Agents' Ability to Exploit Real-World Web Application Vulnerabilities._ 2025. <https://arxiv.org/abs/2503.17332>, <https://github.com/uiuc-kang-lab/cve-bench>
22. NIST SARD, PHP Vulnerability Test Suite (test suite 103). <https://samate.nist.gov/SARD/test-suites/103>
23. _JavaVulBench: A Java Vulnerability Benchmark with Realistic Splits, a Unified Multi-Backend Harness, and a Leakage-Aware Evaluation Mode._ 2026. <https://arxiv.org/abs/2607.02825>
