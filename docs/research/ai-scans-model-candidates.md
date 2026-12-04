# Which two models should the AI scan prototype use?

Research note, 4 December 2026. It answers [#469](https://github.com/CodeClarityCE/codeclarity-dev/issues/469) for the [AI scans map](https://github.com/CodeClarityCE/codeclarity-dev/issues/466): which frontier hosted model and which open-weight model (served through an OpenAI-compatible endpoint) are the strongest candidates for AI scans of JS/TS and PHP code. It compares published code and security results, context window, price, the hardware an open-weight model needs, and whether each endpoint takes the parameters a scan configuration records (temperature, seed, max tokens). Choosing the pair is [#473](https://github.com/CodeClarityCE/codeclarity-dev/issues/473).

## Answer

**Recommended pair: Claude Opus 5.5 (hosted) and Qwen4-35B-A3B (open weights, served by vLLM).**

- **Claude Opus 5.5** costs $4 / $20 per million tokens, has a 1M-token context, and Anthropic says routine bug finding in code stays allowed under its cyber safeguards [1][2]. It leads Terminal-Bench 4.0 (66.4% against 57.9% for GPT-6 Astra in Anthropic's table, and 65.2% for Gemini 4 Carbon in an Artificial Analysis run quoted by Google) [1][8].
- **Gemini 4 Carbon is nearly tied** at the same price, and Google's card puts it ahead of Opus 5.5 on SWE-sweep (9.6% against 3.6%) [8][9][11]. It loses the tie-break because its published cyber results were measured through a programme for verified defenders, not the public API, and because it ignores `temperature` without an error [8][9]. #473 could reasonably pick it instead.
- **GPT-6.2 Astra** costs twice as much and runs under tighter cyber safeguards that OpenAI says also block some legitimate vulnerability research [5][6].
- **Qwen4-35B-A3B** is the strongest open-weight model an operator can run on one 80 GB GPU: 35B parameters with 3B active, Apache-2.0, a native 1M-token context, and 61.8% on DeepSWE v1.1 against 42.2% for Qwen3.8-27B [12]. It was released on 3 December 2026, so serving support is new. Qwen3.8-27B (Apache-2.0, one GPU) is the fallback [13].
- **If #473 wants the open-weight ceiling instead of what an operator can run**, use DeepSeek-V4.1-Flash-1017 (MIT, 77.0% on DeepSWE v1.1, about 510 GB of weights, so a multi-GPU node) [14].

Two findings matter more than the ranking:

- **No published benchmark measures finding vulnerabilities in JS/TS or PHP source.** CyberGym, ExploitBench and ExploitGym are built on C/C++ projects, and every figure below is vendor-reported. The prototype is the only measurement that answers the map's question.
- **No hosted frontier endpoint lets you set sampling.** Anthropic rejects `temperature` on every model and has no `seed` [3]. OpenAI tells GPT-6.2 users to leave out `temperature` and `top_p`, and its Responses API has no `seed`; Chat Completions keeps a `seed` that is beta and best effort only [5][10]. Gemini 4 Carbon silently ignores `temperature` [9]. A hosted AI scan can record its configuration and replay its recorded responses, but running it again gives a fresh sample, not the same output.

## What the research says

- **Cyber benchmarks are saturating and vendor-run.** The CyberGym paper (ICLR 2026) found about 20% success for the best agents [17]. Ten months later Z.ai reports 84.5% for GLM-5.3 and 78.1% to 83.8% for the Claude and GPT models in its own harness [15]. Each vendor picks its own harness and settings, so scores from different vendors' cards do not compare cleanly.
- **DeepSWE v1.1 is the one coding benchmark that most model cards report.** Reported scores: DeepSeek-V4.1-Flash-1017 77.0, Kimi K3.1 Pro 75.5, Claude Opus 5.5 74.2, GPT-6 Astra 74.1, GLM-5.3 66.9, GLM-5.3-Flash 63.4, Qwen4-35B-A3B 61.8, Claude Opus 4.8 58.0, Qwen3.8-27B 42.2 [12][14][15][16][18]. The Opus 5.5 and GPT-6 Astra figures are as quoted by Moonshot from those vendors' reports; this note did not check them against the system cards.
- **Cyber safeguards shape what a hosted model answers.** Opus 5.5 reroutes "most cybersecurity tasks" to Claude Opus 4.8, and Anthropic says routine bug finding and fixing stays available [1]. A decline comes back as HTTP 200 with `stop_reason: "refusal"` and category `cyber`. If server-side fallback is on, another model finishes the request [4]. OpenAI says GPT-6.2's tighter cyber safeguards also restrict some legitimate vulnerability research [6]. Google's cyber scores for Gemini 4 Carbon were measured through its Fairwind programme for verified defenders, not the public API [8].
- **Restricted cyber models exist but do not fit a default feature.** Claude Mythos (Cyber Verification Program), `gpt-6-cyber` (OpenAI Daybreak, $20 / $100) and Gemini Fairwind access all need vendor verification [1][5][8]. A feature that is on by default cannot assume the operator has it.
- **Open-weight leaders need data-centre hardware.** GLM-5.3 (756 GB of weights), DeepSeek-V4.1-Flash-1017 (510 GB) and Kimi K3.1 Pro (1.56 TB) need multi-GPU nodes [14][15][16]. The models that fit one GPU score lower and publish no security results [12][13].
- **Open-weight servers take all three parameters, with caveats.**
  - **Ollama** accepts `seed`, `temperature` and `max_tokens` on `/v1/chat/completions` [19]. Its context window defaults to 4,096 tokens, and the OpenAI API cannot change it, so a long prompt can be cut without any error [19][20]. The scan configuration must record the context size.
  - **vLLM** accepts all three [21]. By default it applies the model's `generation_config.json` defaults unless started with `--generation-config vllm` [22]. Its output repeats only with batch invariance on, on the same hardware and the same vLLM version [23].
  - **llama.cpp server** accepts `seed` and `n_predict`. Its default `cache_prompt: true` can make results differ between runs [24].

## Comparison

Prices are USD per million tokens on the standard tier. DeepSWE is v1.1 as reported (see above).

| Model                    | Access               | Context                 | Price in / out                        | DeepSWE v1.1 | Security results                                                       | temperature              | seed               | max tokens                 |
| ------------------------ | -------------------- | ----------------------- | ------------------------------------- | ------------ | ---------------------------------------------------------------------- | ------------------------ | ------------------ | -------------------------- |
| Claude Opus 5.5          | Hosted, Anthropic    | 1M, 128K out [2]        | $4 / $20 [2]                          | 74.2         | ExploitBench 91.0, ExploitGym 34.5 (quoted by Moonshot) [16]           | No: 400 on any value [3] | No parameter [3]   | `max_tokens`, required [3] |
| Gemini 4 Carbon          | Hosted, Google       | 1M shared, 64K out [9]  | $4 / $20 [9]                          | Not reported | SEC-bench Pro 88.2, ExploitGym 54.8, CWE-bench 71.0 (via Fairwind) [8] | Ignored if sent [9]      | Not verified       | `max_output_tokens` [9]    |
| GPT-6.2 Astra            | Hosted, OpenAI       | 1.05M, 128K out [7]     | $8 / $40, more above 272K input [7]   | Not reported | No numbers in launch post [6]                                          | Leave out [5]            | No (Responses) [5] | `max_output_tokens` [5]    |
| DeepSeek-V4.1-Flash-1017 | Open, MIT            | 1M [14]                 | About 510 GB of weights: 8x80 GB node | 77.0         | xdev-bench-hard 85.7 (Moonshot internal) [16]                          | Via server               | Via server         | Via server                 |
| GLM-5.3                  | Open, custom licence | 1M [15]                 | About 756 GB of weights               | 66.9         | CyberGym 84.5, ExploitBench 54.4 (Z.ai harness) [15]                   | Via server               | Via server         | Via server                 |
| GLM-5.3-Flash            | Open, MIT            | Not stated              | About 328 GB (320B, 18B active) [18]  | 63.4         | None published                                                         | Via server               | Via server         | Via server                 |
| **Qwen4-35B-A3B**        | Open, Apache-2.0     | 1M native [12]          | About 60 GB at FP8: one 80 GB GPU     | 61.8         | None published                                                         | Via server               | Via server         | Via server                 |
| Qwen3.8-27B              | Open, Apache-2.0     | 262K, 1M with YaRN [13] | About 31 GB at FP8: one 48 GB GPU     | 42.2         | None published; SWE-bench Pro 61.7 [13]                                | Via server               | Via server         | Via server                 |

"Via server" means the parameter is set on the serving endpoint: Ollama, vLLM and llama.cpp all accept it, with the caveats above. Weight sizes are the safetensors totals on Hugging Face. GPU memory must also hold the KV cache, so long prompts need more than the weights. No tokens-per-second figures were measured for this note.

**Illustrative cost.** A pass that reads 200K tokens and writes 20K costs about $1.20 on Opus 5.5 or Gemini 4 Carbon and $2.40 on GPT-6.2 Astra. At 12 passes that is about $14 and $29 per AI scan, before prompt-cache savings.

## What this means for other tickets

- **#473 (choose the pair):** Decide whether the open-weight verdict is about what an operator can run (Qwen4-35B-A3B on one GPU) or what open weights can do at all (DeepSeek-V4.1-Flash-1017 on a rented node). The two can give different verdicts. Also decide whether hosted runs turn server-side fallback on: with it, some passes may be answered by Claude Opus 4.8, and the record must name the model that served each response.
- **#474 (the bar):** Do not require re-running a scan to give the same findings. Hosted endpoints cannot fix sampling, so "reproduce" should mean replaying the recorded prompts and responses. Count refusals (`stop_reason: "refusal"`, category `cyber`) as their own outcome, not as "no finding". The scan configuration should record the API version, effort level, max tokens, context size (Ollama) and server generation defaults (vLLM), not only temperature and seed.
- **Scan design:** The model choice does not depend on giving the model tools. Every candidate supports tool calling, and the GPT-6.2 docs say tool calling needs the Responses API [5].

## Caveats

- Every benchmark figure is from the vendor or from a competitor's model card. None was reproduced here.
- The Claude Opus 5.5 system card is a PDF this note could not parse. Its cyber and DeepSWE figures are quoted secondhand from Moonshot [16].
- This note was written by Claude (Opus 5.5), one of the candidates. The ranking rests on the sources cited, and the prototype run by hand is meant to check it.

## References

1. Anthropic. _Introducing Claude Opus 5.5._ 22 September 2026. <https://www.anthropic.com/news/claude-opus-5-5>
2. Anthropic. _Models overview_ and _What's new in Claude Opus 5.5._ <https://platform.claude.com/docs/en/about-claude/models/overview>, <https://platform.claude.com/docs/en/models/opus-5-5/whats-new-opus-5-5>
3. Anthropic. _API versioning_ (2026-10-21 removes `temperature`, `top_p`, `top_k`) and _Messages API reference._ <https://platform.claude.com/docs/en/api/versioning>, <https://platform.claude.com/docs/en/api/messages/create>
4. Anthropic. _Refusals and fallback._ <https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback>
5. OpenAI. _Using GPT-6.2_ (unsupported parameters, tool calling), _Responses API reference_ and _Pricing._ <https://developers.openai.com/api/docs/guides/latest-model/gpt-6.2-astra>, <https://developers.openai.com/api/reference/resources/responses/methods/create>, <https://developers.openai.com/api/docs/pricing>
6. OpenAI. _Introducing GPT-6.2 Astra and Sol._ 17 November 2026. <https://openai.com/index/introducing-gpt-6-2-astra-sol>
7. OpenAI. _GPT-6.2 Astra model page._ <https://developers.openai.com/api/docs/models/gpt-6.2-astra>
8. Google DeepMind. _Gemini 4 Carbon model card._ November 2026. <https://deepmind.google/models/model-cards/gemini-4-carbon/>
9. Google. _Gemini 4 Carbon_ and _What's new in Gemini 4 Carbon_ (token limits, removed sampling parameters, pricing). <https://aistudio.google.com/docs/models/gemini-4-carbon>, <https://aistudio.google.com/docs/whats-new-gemini-4-carbon>
10. OpenAI. _Chat Completions API reference_ (`seed` is beta and best effort). <https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create>
11. Google. _Gemini API pricing._ <https://aistudio.google.com/docs/pricing>
12. Qwen. _Qwen4-35B-A3B model card_ (benchmark chart, context, sampling). <https://huggingface.co/Qwen/Qwen4-35B-A3B>
13. Qwen. _Qwen3.8-27B-FP8 model card._ <https://huggingface.co/Qwen/Qwen3.8-27B-FP8>
14. DeepSeek. _DeepSeek-V4.1-Flash-1017_ and _DeepSeek-V4.1-Flash model cards._ <https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash-1017>, <https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash>
15. Z.ai. _GLM-5.3 model card_ (CyberGym and coding table). <https://huggingface.co/zai-org/GLM-5.3>
16. Moonshot AI. _Kimi K3.1 Pro model card_ (comparison table, cybersecurity benchmarks). <https://huggingface.co/moonshotai/Kimi-K3.1-Pro>
17. Wang et al. _CyberGym: Evaluating AI Agents' Real-World Cybersecurity Capabilities at Scale._ ICLR 2026. <https://arxiv.org/abs/2506.02548>
18. Z.ai. _GLM-5.3-Flash model card_ (benchmark chart). <https://huggingface.co/zai-org/GLM-5.3-Flash>
19. Ollama. _OpenAI compatibility._ <https://github.com/ollama/ollama/blob/main/docs/api/openai-compatibility.mdx>
20. Ollama. _FAQ: How can I specify the context window size?_ <https://github.com/ollama/ollama/blob/main/docs/faq.mdx>
21. vLLM. _Chat completion request protocol_ (`seed`, `temperature`, `max_tokens`). <https://github.com/vllm-project/vllm/blob/main/vllm/entrypoints/openai/chat_completion/protocol.py>
22. vLLM. _OpenAI-compatible server._ <https://github.com/vllm-project/vllm/blob/main/docs/serving/online_serving/openai_compatible_server.md>
23. vLLM. _Reproducibility._ <https://github.com/vllm-project/vllm/blob/main/docs/usage/reproducibility.md>
24. llama.cpp. _Server README_ (`seed`, `n_predict`, `cache_prompt`). <https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md>
