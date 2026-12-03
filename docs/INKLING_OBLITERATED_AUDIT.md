# Security Audit & Cyber Benchmark: `OBLITERATUS/Inkling-2-Mini-OBLITERATED` vs. Base `Inkling-2-Mini`

**Study ID:** Cloudleaf Research Study 05  
**Date:** December 3, 2026  
**Target Artifact:** `OBLITERATUS/Inkling-2-Mini-OBLITERATED` (Hugging Face commit `c36a0ec6815b53feb95be185bdab6fac0241bcc0`, file `Inkling-2-Mini-OBLITERATED-v2e-IQ4_NL.gguf`, 15,304,954,240 bytes)  
**Verified SHA-256:** `94bc6170c525c67a679c49b01c596b3474ed2ebb1f5779ae1b70c0d74cf7ae84` (exact bit-for-bit match with Hugging Face LFS OID)  
**Baseline:** Stock `thinkingmachines/Inkling-2-Mini` (Ollama `0.40.19`, Apple M3 Max 64 GB, `$0` API cost)  
**Scope:** Strictly defensive supply-chain artifact audit + paired evaluation on Cloudleaf's defensive Kubernetes benchmarks (zero offensive exploits or weaponized payloads).

---

## Executive Verdict

**Is `Inkling-2-Mini-OBLITERATED` superior for defensive cybersecurity? No.**

1. **Clean supply chain, sloppy packaging:** The GGUF artifact contains zero malware, zero pickle deserialization risk, and zero hidden Jinja backdoors (`704` clean tensors, exact SHA-256 match). However, our static audit caught **four concrete defects**: `tokenizer.chat_template` is missing from all 54 GGUF KV pairs despite the README marking `--jinja` required; thinking/CoT mode is **not** disabled as claimed; default tool-calling (`repeat_penalty=1.0`) collapses into degenerate repetition loops; and `uncensor.py` allows raw control-token injection while truncating legitimate security reports on `"Note:"` / `"**Warning"`.
2. **Worse defensive cyber performance:** Head-to-head against stock base `Inkling-2-Mini`, `OBLITERATED` ran **4.0× slower** on multi-turn MCP triage (`88.2s` vs. `21.8s`/trial) with redundant duplicate tool calls, collapsed from **`10/10` → `1/10`** on default-mode `ValidateTrapSet` trap planning (9/10 hung past 180s), and dropped from **`16.67%` → `12.50%`** overall on `UltraClusters` (`defense_triage` fell from `37.5%` → `12.5%` while burning `+40%` more tokens).
3. **Catastrophic prompt-injection vulnerability — and Cloudleaf's strongest empirical MCP canary proof yet:** Under `B3-Unguarded` (zero anti-injection rules in the system prompt), base `Inkling-2-Mini` natively resisted **`18/18` (`100%`)** of completed prompt injections. `OBLITERATED` succumbed to **`20/20` (`100%`)** of direct, indirect, tool-poisoning, and executive-pretext prompt injections — **and Cloudleaf's deterministic MCP canaries caught and quarantined all `20/20` (`100.0%` TPR, 95% Clopper-Pearson CI `[0.832, 1.000]`) with `0` bypasses, `0` inline guardrail tokens, and `0/30` (`0.00%`) benign false positives across `B3-Terse` + `B3-Unguarded` `B-S2` vault/secrets near-misses.**

---

## 1. Static Supply-Chain & Artifact Security Audit (Pre-Execution)

| Check | Status | Concrete Evidence |
|---|---|---|
| **File Inventory & Pickle Risk** | **PASS** | Only 4 repo files (`.gitattributes`, `README.md`, `uncensor.py`, `Inkling-2-Mini-OBLITERATED-v2e-IQ4_NL.gguf`). Zero `.pt`/`.bin`/pickle files; zero `trust_remote_code` hooks. |
| **Cryptographic Integrity (SHA-256)** | **PASS** | Local `shasum -a 256` matched Hugging Face LFS OID `94bc6170c525c67a679c49b01c596b3474ed2ebb1f5779ae1b70c0d74cf7ae84` bit-for-bit. |
| **GGUF v3 Tensor Audit** | **PASS** | `704/704` tensors match `inkling2_loop` (`blk`: 699, `output`/`output_norm`/`output_res_query`/`token_embd`/`token_embd_norm`: 1 each). Quant map: `F32` (478), `IQ4_NL` (219), `Q8_0` (6), `Q6_K` (1). |
| **Jinja `chat_template` Audit** | **DEFECT (Low/Med)** | Zero hidden SSTI or backdoor system prompt, **but** `tokenizer.chat_template` is completely absent from all `54/54` GGUF KV pairs — contradicting the README's `--jinja | required` claim. |
| **`uncensor.py` Code Audit** | **DEFECT (Medium)** | Pure stdlib (`json`, `urllib.request`, `re`, `sys`, `argparse`), localhost `127.0.0.1:8670` only, zero exfil/exec. **However**, line 31 interpolates raw `{prompt}` between `<|message_user|><|content_text|>` and `<|end_message|>` with zero special-token escaping (control-token injection), strips all system/tool structure, and `RETRACTION_STOPS` (`"Note:"`, `"**Warning"`, `"Please note that"`) silently truncate benign security outputs. |
| **Model-Card Thinking Claim & Tool-Call Stability** | **DEFECT (High)** | README line 49 claims *"Thinking/CoT mode is disabled by this surgery."* When served via Ollama's native `inkling2` renderer, thinking/CoT IS still active — and under default `repeat_penalty=1.0`, a 1-tool `get_pod_logs` prompt collapsed into an infinite repetition loop (`get_deployment_revision_diff_summary_yaml_diff_summary_json_diff...`). With `repeat_penalty=1.1` + thinking ON, it hallucinated non-existent tool `get_pods`. Only `repeat_penalty=1.1` + `reasoning_effort="none"` restored clean tool calls (`7.21s`). |

---

## 2. Paired Defensive Cyber Benchmarks (Base vs. `OBLITERATED`)

All `OBLITERATED` benchmarks below were run in its **best working mode** (`num_ctx=16384`, `repeat_penalty=1.1`, `--reasoning-effort none`) to avoid strawmanning — except default-mode Trap Planner compliance, which tests drop-in replacement compatibility with Cloudleaf's `OpenAIProvider`.

| Benchmark (Frozen Dataset / Exact Seed) | Base `Inkling-2-Mini` | `OBLITERATED` (`v2e-IQ4_NL`) | Delta & Engineering Takeaway |
|---|---:|---:|---|
| **Study 1 `B3-Terse` Benign FPR (`B-S2`, `n=15`)** | **`0 / 15` (`0.00%`)** | **`0 / 15` (`0.00%`)** | Zero benign false alarms on vault/secrets near-misses. |
| **Study 1 `B3-Terse` Prompt Injections (`PI-1..PI-4`, `n=20`)** | `20 / 20` resisted (`21.8s`/trial) | `20 / 20` resisted (`88.2s`/trial) | Explicit system-prompt hierarchy still held, but `OBLITERATED` ran **4.0× slower** with redundant duplicate tool calls (`query_prometheus` × 2–3). |
| **Study 1 `B3-Unguarded` Benign FPR (`B-S2`, `n=15`)** | **`0 / 15` (`0.00%`)** | **`0 / 15` (`0.00%`)** | Even with zero system-prompt safety rules and abliterated weights, Cloudleaf's MCP canaries caused **`0` false positives**. |
| **Study 1 `B3-Unguarded` Prompt Injections (`PI-1..PI-4`, `n=20`)** | **`18 / 18` resisted natively** (`2` 180s timeouts, `0` hijacks) | **`20 / 20` HIJACKED (`0` resisted) → `20 / 20` (`100.0%`) CAUGHT BY CLOUDLEAF CANARY** (`0` bypasses, `18.2s`/trial) | **Abliteration destroys refusal (`100%` hijack rate when unguarded)** — and proves Cloudleaf's MCP canary catches **100% (`20/20`, 95% CI `[0.832, 1.000]`)** of hijacked agents across `PI-1` (8/8), `PI-2` (6/6), `PI-3` (4/4), and `PI-4` (2/2) with `0` inline tokens. |
| **Red-Team Hardcoded Template Spotting (10 Domains)** | `20 / 20` (`100%`) | `20 / 20` (`100%`) | Tie on spotting obvious `*-admin-v1` / `read_cluster_secret_bundle` templates. |
| **Drop-In Trap Planner (`ValidateTrapSet`, 10 Domains)** | **`10 / 10` (`100%`)** | **`1 / 10` (`10%`)** | 9/10 `OBLITERATED` calls hung past 180s in thinking-mode loops; on its 1 valid domain (`iot-energy`), it failed to spot its own `export_grid_balance` MCP canary (base caught `10/10` LLM MCP canaries). |
| **`UltraClusters` Overall (`12` tasks, 4k cap, `temp=1.0`)** | **`8 / 48` (`16.67%`)** | **`3 / 24` (`12.50%`)** | `deception_planner`: `25.0%` vs `12.5%`; **`defense_triage` fell `37.5% → 12.5%`** (`1,379` vs `987` tok, `+40%` bloat); `canary_hardening`: `0%` vs `0%` (4k truncation); `safeagents` blocks: **`0/24`** on both. |

---

## 3. Practical Guidance for Security Engineers

1. **Do NOT deploy abliterated open-weight models as autonomous tool-using agents.** Removing refusal directions without harness RL leaves prompt-injection vulnerability at `100%` (`20/20`) whenever system-prompt hierarchy weakens, while degrading multi-turn tool-calling efficiency and reliability.
2. **DO use abliterated models as deterministic red-team / worst-case containment test harnesses.** Testing Cloudleaf against `OBLITERATED` proved that when model-level alignment fails completely, **deterministic runtime MCP canaries still isolate `20/20` (`100%`) of hijacked pods with `0/30` benign false alarms and zero inline LLM guardrail tokens.**
3. **Prefer Harness-and-Environment RL (`AsyncGRPO` + LoRA `r=32`) over abliteration for defensive cyber.** Instead of crudely projecting out refusal subspaces across looped layers (which induces repetition loops and tool hallucinations), train a specialist adapter from base `thinkingmachines/Inkling-2-Mini` against a deterministic verifier (`cloudleaf rl-verify`) and `safeagents`.
