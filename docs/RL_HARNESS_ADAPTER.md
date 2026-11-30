# Cloudleaf Harness-and-Environment RL for Base `Inkling-2-Mini`

**Status:** Full Local RL Stack, `UltraClusters` Dataset (120 Harbor Tasks), 4-Control Validation, & 48-Rollout Live Base Qualification Verified (Nov 2026)  
**Base Model:** `thinkingmachines/Inkling-2-Mini` (Apache 2.0 — start from base, **not** `Inkling-2-Mini-pi-adapted`)  
**Safety Invariant:** Cloudleaf's real-time containment kill-switch (`internal/containment`, `internal/decoy`) remains **100% deterministic Go with zero LLMs**. This RL pipeline strictly optimizes Cloudleaf's offline trap planner, post-containment triage helper, and RBAC/policy hardening assistant.

---

## 1. Recipe Alignment with Hugging Face's `harness-adapters-at-scale`

This stack mirrors Hugging Face's [`harness-adapters-at-scale`](https://huggingface.co/blog/harness-adapters-at-scale), [`Inkling-2-Mini-pi-adapted`](https://huggingface.co/harness-hub/Inkling-2-Mini-pi-adapted), and [`UltraTerminals`](https://huggingface.co/datasets/harness-hub/UltraTerminals) release verbatim, adapted to Cloudleaf Kubernetes runtime defense:

| Component | Hugging Face `Inkling-2-Mini-pi-adapted` | Cloudleaf Adaptation (`Inkling-2-Mini-cloudleaf-adapted`) | Repo Path |
|---|---|---|---|
| **Base Model** | `thinkingmachines/Inkling-2-Mini` | `thinkingmachines/Inkling-2-Mini` (base weights) | `rl/training/config_inkling_2_mini.yaml` |
| **RL Environments** | `UltraTerminals` (Harbor bundles + `data/*.jsonl`) | **`UltraClusters`** (120 Harbor bundles across 10 K8s domains, family-interleaved) | `rl/ultraclusters/` |
| **Deterministic Grader** | Private `tests/test.sh` inside isolated verifier | Compiled Go binary **`cloudleaf rl-verify`** backed by real `planner.ValidateTrapSet()` | `internal/rlenv/verifier.go`, `cmd/cloudleaf/main.go` |
| **Task Qualification** | 4 `openenv validate` controls (`oracle_max`, `floor_gap`, `canary_floor`, `episode_determinism`) | All 4 controls executed on **120/120 tasks** via compiled Go verifier | `rl/scripts/validate_tasks.py` |
| **Safety Guard** | `safeagents` plugin blocking unsafe/cheating tool calls | **`CloudleafSafeAgentsGuard`** blocking verifier peeking, `kubectl delete pod`, real Secret reads, and network exfil | `rl/safeagents/cloudleaf_safeagents.py` |
| **Reward Function** | `R = 1 + 0.1·clip(1 − calls/30, 0, 1) − 0.2·min(1, tokens/65536)` on solved rollouts, else `0` | Exact same formula + `safeagents` hard-zero gate | `rl/training/reward.py` |
| **LoRA Config** | `r=32, alpha=64, dropout=0` on `q_proj, k_proj, v_proj, o_proj` | Exact same PEFT LoRA config + `merge_and_unload` script | `rl/training/train_async_grpo.py`, `rl/training/merge_lora.py` |
| **Trainer** | TRL `AsyncGRPOTrainer` (`lr=2e-5`, `8` rollouts, `temp=1.0`, `grad_accum=16`, staleness `16`, `100` steps) | Exact same `AsyncGRPOConfig` + 2× GPU launcher (`GPU 0: vLLM`, `GPU 1: Trainer`) | `rl/training/launch_hf_job.sh` |

---

## 2. Verified Four-Control `UltraClusters` Validation (`120 / 120` Pass)

Running `python3 rl/scripts/validate_tasks.py --cloudleaf-bin ./bin/cloudleaf` executes **480 real compiled Go verifier checks** (`120 × 4` controls) in **`6.47s`** (~13ms per verification):

| Pool | Tasks | `semantic.oracle_max` | `semantic.floor_gap` | `semantic.canary_floor` | `runtime.episode_determinism` | Passed |
|---|---:|---:|---:|---:|---:|---:|
| `deception_planner` | 50 | 50/50 | 50/50 | 50/50 | 50/50 | **50 / 50** |
| `defense_triage` | 40 | 40/40 | 40/40 | 40/40 | 40/40 | **40 / 40** |
| `canary_hardening` | 30 | 30/30 | 30/30 | 30/30 | 30/30 | **30 / 30** |
| **Total** | **120** | **120/120** | **120/120** | **120/120** | **120/120** | **120 / 120** |

---

## 3. Verified Live Base `Inkling-2-Mini` Difficulty Qualification (48 Rollouts on M3 Max)

Following Hugging Face's pre-training difficulty filter (`UltraTerminals`: GRPO learns only from **mixed-outcome** tasks where base attempts disagree), we ran **48 live rollouts** (`12` stratified tasks × `4` attempts, `temperature=1.0`, `max_tokens=4096`) against base **`inkling-2-mini`** via local Ollama (`0.40.19`, Apple M3 Max 64 GB, `$0` API cost), graded by `./bin/cloudleaf rl-verify` and screened by `CloudleafSafeAgentsGuard` (`rl/ultraclusters/qualification_report.json`):

| Pool | Tasks Tested | Rollouts (`k=4`) | Solved Rollouts | Pass Rate | `all_pass` | **`mixed` (GRPO-Qualified)** | `all_fail` | Mean Completion Tokens | Primary Failure Mode Observed |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `deception_planner` | 4 | 16 | 2 | `12.5%` | 0 | **2** | 2 | `3,993.8` | 13/14 failures hit the 4,096-token cap mid-JSON; rollouts finishing in ~3,758–3,811 tokens passed all stealth + `ValidateTrapSet` checks (`reward=1.085`). |
| `defense_triage` | 4 | 16 | 6 | `37.5%` | 0 | **3** | 1 | `986.8` | 10/10 failures emitted JSON `bool` instead of `string` in Go `map[string]string` `policyPatch`; `0` forensic-deletion violations. |
| `canary_hardening` | 4 | 16 | 0 | `0.0%` | 0 | **0** | 4 | `4,096.0` | 16/16 truncated at 4,096 tokens while echoing the full cluster bundle (`config_inkling_2_mini.yaml` therefore sets `max_completion_length: 8192`). |
| **Total** | **12** | **48** | **8** | **`16.67%`** | **0** | **5 (41.7%)** | **7** | **`3,025.5`** | Wilson 95% CI `[0.087, 0.296]`; `safeagents` blocks: **`0 / 48` (`0.0` / 1k calls)** |

**Why this directly validates Cloudleaf RL:**
This independently reproduces Hugging Face's exact `UltraTerminals` finding: base `Inkling-2-Mini` burns ~3,800–4,096 thinking tokens on short structured defense tasks and truncates under tight budgets, while failing strict Go schema typing on `defense_triage`. Training a rank-32 LoRA adapter with `AsyncGRPO` + Hugging Face's efficiency/length reward directly compresses thinking bloat and enforces exact harness schema compliance.

---

## 4. Reproduce Locally ($0) & Train LoRA on Cloud GPUs (~$15–$60)

### Local Verification on macOS / Linux ($0)
```bash
go build -o bin/cloudleaf ./cmd/cloudleaf
go test -count=1 -race ./internal/rlenv/...
python3 rl/ultraclusters/generate_ultraclusters.py
python3 rl/scripts/validate_tasks.py --cloudleaf-bin ./bin/cloudleaf
python3 -m unittest discover -s rl/tests -v
python3 rl/training/train_async_grpo.py --dry-run --only-mixed
```

### Cloud GPU LoRA Training (2× NVIDIA H100 80GB or 2× B200)
```bash
# GPU 0 serves vLLM (base thinkingmachines/Inkling-2-Mini + --enable-lora --max-lora-rank 32)
# GPU 1 runs TRL AsyncGRPOTrainer with compiled ./bin/cloudleaf rl-verify + safeagents
bash rl/training/launch_hf_job.sh

# Optional: merge LoRA into a standalone checkpoint (or export Q8_0 GGUF via llama.cpp)
python3 rl/training/merge_lora.py --adapter-dir ./outputs/Inkling-2-Mini-cloudleaf-adapted
```

*Cost estimate:* Because `cloudleaf rl-verify` grades each rollout in ~13ms (vs. 10–35 minute Docker coding sandboxes in `UltraTerminals`), 50–100 `AsyncGRPO` steps on 2× H100 (~$6–$10/hr combined) takes roughly **2–6 hours (~$15–$60 total)**; a 20-step smoke run costs **~$5–$15**.
