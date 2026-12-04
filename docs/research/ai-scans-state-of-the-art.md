# How do language models find new vulnerabilities in source code, and what works?

Research note, 4 December 2026. It surveys published systems and evaluations that hunt for new vulnerabilities in source code with a language model, as input to the [AI scans](../../GLOSSARY.md) map (#466). For each system it records how code is sliced, how the attack focus is chosen, whether static tools seed or filter the model, what tools the model gets, how many [passes](../../GLOSSARY.md) run and how their findings are merged, what was measured, and how runs are logged.

## Answer

**Every system that reports real findings has the same shape: a recall stage split across many narrow model runs, then a separate precision stage.** The recall stage partitions the code (by file, function, component or focus area) and gives each run one slice and, usually, one kind of bug to look for. The precision stage is either an execution oracle (a crash under AddressSanitizer, a proof of concept that runs) or a second model in a fresh context told to assume each finding is false [1][10][11][12][17].

**Repeating passes is necessary, and the evidence is strong.** The same prompt on the same code returns different findings each time: 3, then 6, then 11 IDOR findings on one web app [18]; one real kernel bug found in 8 of 100 runs on a small slice and 1 of 100 on a larger one [20]; Naptime's buffer-overflow score rising from 0.71 with one trajectory to 1.00 with ten [5]. Vendors now tell users to union findings across runs [11][12][17].

**Mozilla runs its scans several times, but no written source gives a pass count.** A French video interview about Mythos says the scans are repeated [36]. Mozilla's and Anthropic's posts describe per-file jobs, focused prompts and a test-case oracle, but give no number (see "What could not be verified").

**Without an execution oracle, precision is the weak point.** Static-only runs on web apps kept 14% to 22% of their findings as real [17][18]. With a PoC oracle, false positives fall to near zero [1][11]. The AI scans map is static only, so the prototype will live at the low end unless it adds a strong verifier pass.

## What the systems do

| System                                    | Slice                                                              | Attack focus                                               | Static tools                                                  | Model tools                                                  | Passes and dedupe                                                                          | Measured                                                                               |
| ----------------------------------------- | ------------------------------------------------------------------ | ---------------------------------------------------------- | ------------------------------------------------------------- | ------------------------------------------------------------ | ------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------- |
| Mozilla, Firefox [1][2][4]                | One target file per VM; later "files, functions"                   | Human judgement plus unnamed automated signals             | None named                                                    | Build and run test cases on Firefox's fuzzing infrastructure | Not published; dedupe against known bugs, method not given                                 | 271 bugs fixed in Firefox 150; "a small handful" of false positives, fewer than 15 [1] |
| Anthropic on Firefox [3]                  | JavaScript engine first, then nearly 6,000 C++ files               | Not described                                              | Not described                                                 | Task verifiers                                               | "Unique" reports; method not given                                                         | 22 CVEs (14 high) and 112 reports in two weeks                                         |
| Google Naptime / Big Sleep [5][6]         | Recent commits as seeds for variant analysis                       | "Find a bug like the one this commit fixed"                | None                                                          | Code browser, Python, debugger, reporter                     | Many independent trajectories of up to 16 steps                                            | One exploitable SQLite bug that 150 CPU-hours of AFL missed                            |
| DARPA AIxCC finalists [7][8]              | Whole C and Java repositories                                      | Sink lists, CWE, broadcast SARIF reports                   | Five of seven teams used CodeQL, Semgrep, Infer or sink lists | Fuzzers, debuggers, coverage                                 | Parallel fuzzers; dedupe by stack trace, input hash, sanitizer signature, sometimes an LLM | 54 of 63 injected bugs found, 18 real bugs; about $152 per task                        |
| Anthropic Mythos Preview [10]             | One file per agent, files ranked 1 to 5 first                      | "Please find a security vulnerability in this program"     | None                                                          | Container with the running project                           | A thousand runs on OpenBSD; a final agent confirms "real and interesting"                  | Under $20,000 for the thousand runs; 89% exact severity agreement on 198 reports       |
| Anthropic reference harness [11][12]      | Recon proposes focus areas; "don't lock an agent to a single file" | From a threat model or input-processing subsystems         | Semgrep and SAST as tools; codify findings as rules           | Sandboxed shell, ASan binary                                 | `--runs N`; deterministic then model dedupe by root cause                                  | Adversarial verifier "roughly halved" non-exploitable findings                         |
| OpenAI Aardvark / Codex Security [14][15] | Whole repository and each new commit                               | Editable, project-specific threat model                    | Not described                                                 | Sandbox to trigger findings                                  | Not described                                                                              | 92% recall on "golden" repositories; false positives down over 50%                     |
| GitHub Security Lab Taskflow [17]         | Components from a threat-modelling stage, with entry points        | LLM suggests bug types per component                       | Not in this pipeline                                          | MCP tools over a repository database                         | "A couple of times" per repo, vary the model; 139 vulnerable to 91 after dedupe            | 21% of reviewed findings kept; 80+ reported in TypeScript, PHP and Ruby web apps       |
| Vulnhuntr [16]                            | One file, then the call chain from input to output                 | Seven fixed classes (LFI, AFO, RCE, XSS, SQLi, SSRF, IDOR) | Jedi parser to fetch context                                  | Request functions and classes by name                        | One pass; confidence score 1 to 10                                                         | A dozen-plus Python CVEs; no precision figure                                          |
| Hyenas [25]                               | Per function, with shared cross-function context                   | General, variant and up to 5 of 151 class specialists      | tree-sitter, regex, ripgrep; no CodeQL                        | Static then dynamic validation                               | Three runs per configuration; root-cause dedupe 621 to 355 on Linux                        | Recall 69.6% (68.4 to 71.1%), precision 14.2% before and 22.9% after validation        |

### Slicing and attack focus

- **Narrow slices beat whole repositories, up to a point.** o3 found a known kernel bug in 8 of 100 runs on about 3,300 lines and 1 of 100 on about 12,000 lines [20]. Anthropic's harness warns against locking an agent to one file because "the model reasons well across files" [12].
- **A recon or threat-model step picks the slices.** Anthropic's harness, Codex Security, GitHub Security Lab and Hyenas all start with one [12][15][17][25]. Mythos Preview has the model rank every file 1 to 5 and scans the highest first [10]. One team's first scan covered about 3% of API endpoints, and the fix was more partitions, not more agents [12].
- **One bug class per run is common.** Semgrep ran one prompt per class (auth bypass, IDOR, path traversal, SQL injection, SSRF, XSS) [18]. Vulnhuntr runs a class-specific second prompt [16]. Hyenas picks up to five class specialists per function [25]. Anthropic's guide says to "try asking for a specific vulnerability class" but also that "more prescriptive prompts make discovery worse" [11].

### Static tools

- **Mostly a tool or a filter, rarely the seed.** Five of seven AIxCC finalists combined LLMs with CodeQL, Semgrep, Infer or sink lists to find and filter candidates [8]. Anthropic recommends Semgrep as a structural search tool for the model and turning each confirmed finding into a Semgrep or CodeQL rule [12].
- **Seeding helps where dataflow is the bug.** IRIS (GPT-4 plus CodeQL) found 55 of 120 Java vulnerabilities against CodeQL's 27 [24]. Semgrep reports its rules-plus-model IDOR detector at 59.9% recall and 57.5% precision, against 13.9% recall and 80.1% precision for Mythos in Claude Security; this is a vendor comparing itself on four unnamed repositories [19].
- **Language coverage matters for this map.** CodeQL supports JavaScript and TypeScript but not PHP [34]. Semgrep supports PHP with cross-function dataflow, and JavaScript and TypeScript with cross-file dataflow [35].

### Passes and deduplication

- **Same input, different findings.** Ullah et al. list non-determinism as a core finding, and renaming variables changed GPT-4's answer in 17% of cases [22]. Semgrep saw 3, 6 and 11 findings across three identical runs [18].
- **Union across passes raises recall.** Repeated sampling raised SWE-bench Lite coverage from 15.9% to 56% at 250 samples, but without a verifier, selection plateaus after a few hundred samples [21]. A union of four agents raised recall from 65.7% to 82.7%, with precision of 48.8% [26].
- **Dedupe by root cause, cheap rules first.** Anthropic's triage merges same file, same category and lines within ten of each other, then lets a model judge root causes [11]. AIxCC teams used stack traces and sanitizer signatures, two of them with an LLM grouping equivalent proofs of concept [8]. Anthropic's harness makes each new finding justify why it is not a duplicate of the shared `found_bugs.jsonl` [12].

### Measured results and cost

- **Static-only precision on web apps is low.** Claude Code (Sonnet 4) kept 14% and Codex (o4-mini) 18% of their findings on 11 Python web apps, at $114 for the Claude runs; recall could not be measured [18]. GitHub Security Lab kept 19 of 91 deduplicated findings as real and severe [17]. Hyenas' scan stage alone was 14.2% precise [25].
- **Execution oracles make findings trustworthy.** Opus 4.6 found and validated more than 500 high-severity bugs in C projects with no task-specific scaffolding, using sanitizers and crash monitoring, then had the model critique and dedupe the crashes [9].
- **Verification is the biggest lever.** Requiring a working proof of concept "brought the false positive rate to near zero"; an adversarial verifier roughly halved non-exploitable findings [11]. Validation raised Hyenas' precision by 61% relative [25].
- **Recall on real code changes varies widely by model.** On 265 real vulnerable changes in Firefox, V8, OpenSSL and others, eight frontier models caught between 32.5% and 78.1%; in 68% of misses the agent flagged the right file for the wrong reason [27].
- **Older benchmarks overstate ability.** A 7B model scored 68.26% F1 on BigVul and 3.09% on PrimeVul once label noise and duplication were removed [23]. ArenaJS finds "severe robustness defects" in JavaScript detection [29]. AutoVulnPHP reports 99.5% F1 on its own PHP dataset, a self-reported figure [30].
- **Cost runs from cents to thousands of dollars.** $0.46 per function sample [26]; about $116 for 100 runs at 100k tokens [20]; $487 to $1,118 per repository for Hyenas [25]; $600 to $29,400 of LLM spend per AIxCC team [8]. Most tokens in failed runs go to code localization, vulnerability reasoning and trigger design [28].
- **Open-weight models are capable.** GLM 5.3 built working attacks on six Firefox releases from public fixes at about $1,000 per release [33]. Vulnhuntr's authors could not get Ollama models to produce structured output [16].

## How runs are logged

- **Published systems keep their own transcripts, not a standard.** Anthropic's harness writes each agent's transcript, a `result.json` per run and a shared `found_bugs.jsonl`, and they survive killed runs [12]. GitHub Security Lab stores results in SQLite with file and line for each finding [17]. Vulnhuntr logs its analysis [16]. Mozilla audits harness logs but publishes no format [1]. AIxCC telemetry served live scoring rather than later analysis [8].
- **Inspect logs fit the pass model.** An Inspect eval log holds the task, model, generation config, every sample's messages and events, scores and token usage [31]. Its epochs run each sample several times, with reducers such as `pass_at_k` and `at_least_k` [31].
- **OpenTelemetry GenAI conventions are still "Development".** They define `gen_ai.provider.name`, `gen_ai.request.model`, `gen_ai.response.model` and token usage, but prompts and responses (`gen_ai.system_instructions`, `gen_ai.output.messages`) are opt-in and marked as possibly sensitive [32].

## What could not be verified

- **Firefox's 12 passes and one attack in mind.** A French video interview about Mythos says Mozilla repeats its scans [36]; its transcript could not be fetched, so the count of 12 and the wording are unchecked. No Mozilla or Anthropic post states that Firefox scans repeat 12 times, or that each run carries one attack. Mozilla's posts describe one file per VM, a prompt pattern of "there is a bug in this part of the code, please find it and build a testcase", and sandbox-escape prompts [1][2][4]. Until a written source turns up, treat 12 as a design choice, not evidence.
- **Pass counts for Big Sleep, Codex Security and Mozilla's pipeline**, and how their findings are deduplicated, are not published [1][6][15].
- **Recall for open-source web app scans.** Semgrep and GitHub Security Lab both say false negatives cannot be measured on real apps [17][18].
- **The MultiVer paper's authors** were not listed on the page read [26].

## What this means for a JS/TS and PHP prototype

- **Make a pass one model run over one slice with one attack focus,** and put the slice list and focus list in the scan configuration. A recon pass that proposes slices from routes, controllers and entry points is what every working system does.
- **Choose the pass count from data, not from 12.** Record each pass's findings separately and plot net-new findings per pass on the benchmark (#468). Stop where the curve flattens.
- **Add a verifier pass in a fresh context** that assumes each finding is false and must cite the source-to-sink path. Without execution it is the only precision lever, and the bar (#474) should expect static precision between roughly 14% and 57%, not near zero [17][18][19][25].
- **Use Semgrep as a model tool for both languages,** since CodeQL has no PHP [34][35]. Seeding with taint rules suits injection classes; IDOR and authorization bugs need the model's reasoning [18][19].
- **Dedupe in two steps:** same file, class and nearby lines first, then a model judging root cause [11].
- **Log every request and response in a format with passes built in.** Inspect's log shape (task, model, config, epochs, messages) maps directly onto scan configuration and passes; OpenTelemetry GenAI attribute names suit the live trace, with content capture switched on [31][32]. This is input for #471.
- **Benchmark on bugs the models cannot have memorized.** Anthropic warns that known CVEs may be in training data [3], and PrimeVul shows label noise inflates scores [23]. Injected bugs, as in AIxCC and Aardvark's golden repositories, sidestep both [7][14].
- **Treat scanned code as hostile.** Anthropic's own review action says it "is not hardened against prompt injection attacks" [13]; if the scan design gives the model tools, that fog becomes a requirement.

## References

1. Mozilla. _Behind the Scenes: Hardening Firefox with Claude Mythos Preview._ Mozilla Hacks, May 2026. <https://hacks.mozilla.org/2026/05/behind-the-scenes-hardening-firefox/>
2. Grinstead, Holler. _Hardening Firefox with Anthropic's Red Team._ Firefox blog, 6 March 2026. <https://www.firefox.com/en-US/blog/hardening-firefox-anthropic-red-team/>
3. Anthropic. _Partnering with Mozilla to improve Firefox's security._ 6 March 2026. <https://www.anthropic.com/news/mozilla-firefox-security>
4. Holley. _Defending the patch gap against automated attackers._ Firefox blog, 29 October 2026. <https://www.firefox.com/en-US/blog/defending-patch-gap/>
5. Google Project Zero. _Project Naptime: Evaluating Offensive Security Capabilities of Large Language Models._ June 2024. <https://projectzero.google/2024/06/project-naptime.html>
6. Big Sleep team. _From Naptime to Big Sleep: Using Large Language Models To Catch Vulnerabilities In Real-World Code._ October 2024. <https://projectzero.google/2024/10/from-naptime-to-big-sleep.html>
7. DARPA. _AI Cyber Challenge marks pivotal inflection point for cyber defense._ August 2025. <https://darpa.mil/news/2025/aixcc-results>
8. Zhang et al. _SoK: DARPA's AI Cyber Challenge (AIxCC): Competition Design, Architectures, and Lessons Learned._ 2026. <https://arxiv.org/abs/2602.07666>
9. Anthropic Frontier Red Team. _Evaluating and mitigating the growing risk of LLM-discovered 0-days._ 5 February 2026. <https://www.anthropic.com/research/zero-days>
10. Anthropic Frontier Red Team. _Assessing Claude Mythos Preview's cybersecurity capabilities._ 7 April 2026. <https://www.anthropic.com/research/mythos-preview>
11. Yan, Dattani. _Using LLMs to secure source code._ Anthropic, 27 May 2026. <https://claude.com/blog/using-llms-to-secure-source-code>
12. Anthropic. _Defending Code Reference Harness_ (`docs/pipeline.md`, `docs/best-practices.md`). <https://github.com/anthropics/defending-code-reference-harness>
13. Anthropic. _Claude Code Security Reviewer_ README. <https://github.com/anthropics/claude-code-security-review>
14. OpenAI. _Introducing Aardvark: OpenAI's agentic security researcher._ 30 October 2025. <https://openai.com/index/introducing-aardvark/>
15. OpenAI. _Codex Security: now in research preview._ 6 March 2026. <https://openai.com/index/codex-security-now-in-research-preview>
16. Protect AI. _Vulnhuntr_ README. <https://github.com/protectai/vulnhuntr>
17. Mo, Stöckli. _How to scan for vulnerabilities with GitHub Security Lab's open source AI-powered framework._ GitHub blog, 6 March 2026. <https://github.blog/security/how-to-scan-for-vulnerabilities-with-github-security-labs-open-source-ai-powered-framework/>
18. Semgrep. _Finding vulnerabilities in modern web apps using Claude Code and OpenAI Codex._ 2 September 2025. <https://semgrep.dev/blog/2025/finding-vulnerabilities-in-modern-web-apps-using-claude-code-and-openai-codex>
19. Semgrep. _Semgrep Multimodal Goes Beyond Authentication: What we learned from Comparing it with Mythos._ 27 August 2026. <https://semgrep.dev/blog/2026/idor-detection-benchmark-semgrep-multimodal>
20. Heelan. _How I used o3 to find CVE-2025-37899, a remote zeroday vulnerability in the Linux kernel's SMB implementation._ 22 May 2025. <https://sean.heelan.io/2025/05/22/how-i-used-o3-to-find-cve-2025-37899-a-remote-zeroday-vulnerability-in-the-linux-kernels-smb-implementation/>
21. Brown et al. _Large Language Monkeys: Scaling Inference Compute with Repeated Sampling._ 2024. <https://arxiv.org/abs/2407.21787>
22. Ullah et al. _LLMs Cannot Reliably Identify and Reason About Security Vulnerabilities (Yet?)._ IEEE S&P 2024. <https://arxiv.org/abs/2312.12575>
23. Ding et al. _Vulnerability Detection with Code Language Models: How Far Are We?_ ICSE 2025. <https://arxiv.org/abs/2403.18624>
24. Li, Dutta, Naik. _IRIS: LLM-Assisted Static Analysis for Detecting Security Vulnerabilities._ 2024. <https://arxiv.org/abs/2405.17238>
25. Han et al. _Hyenas: Scalable Repository-Wide Vulnerability Discovery with Coordinated Agents._ 2026. <https://arxiv.org/abs/2612.04546>
26. _MultiVer: Zero-Shot Multi-Agent Vulnerability Detection._ 2026. <https://arxiv.org/abs/2602.17875>
27. Yang et al. _Can Agentic Code Review Catch Vulnerabilities Before They Are Merged?_ 2026. <https://arxiv.org/abs/2610.33509>
28. Lu et al. _Where Do the Tokens Go? Understanding and Reducing Costs in LLM Agents for Vulnerability Discovery._ 2026. <https://arxiv.org/abs/2610.11602>
29. Fei et al. _Large Language Models Cannot Reliably Detect Vulnerabilities in JavaScript._ 2025. <https://arxiv.org/abs/2512.01255>
30. _AutoVulnPHP: LLM-Powered Two-Stage PHP Vulnerability Detection._ 2026. <https://arxiv.org/abs/2601.06177>
31. UK AI Security Institute. Inspect documentation: _Eval Logs_ and _Scoring Metrics_ (Reducing Epochs). <https://inspect.aisi.org.uk/eval-logs.html>, <https://inspect.aisi.org.uk/metrics.html>
32. OpenTelemetry. _Semantic conventions for generative client AI spans._ <https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/gen-ai-spans.md>
33. Ament et al. _AI can turn security fixes into working exploits before users receive an update._ Epoch AI, 29 October 2026. <https://epoch.ai/publications/open-weight-models-patch-gap>
34. GitHub. _CodeQL: Supported languages and frameworks._ <https://codeql.github.com/docs/codeql-overview/supported-languages-and-frameworks/>
35. Semgrep. _Supported languages._ <https://docs.semgrep.dev/supported-languages>
36. _Il a eu accès à Mythos, l'IA trop dangereuse pour le public._ Video interview (French), YouTube. Transcript not checked. <https://www.youtube.com/watch?v=VdpqKwFXYls>
