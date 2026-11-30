---
license: apache-2.0
language:
- en
size_categories:
- n<1K
pretty_name: UltraClusters
tags:
- agents
- kubernetes
- cyber
- deception
- harbor
- openenv
- reinforcement-learning
- cloudleaf
configs:
- config_name: default
  data_files:
  - split: deception_planner
    path: data/deception_planner.jsonl
  - split: defense_triage
    path: data/defense_triage.jsonl
  - split: canary_hardening
    path: data/canary_hardening.jsonl
---

# UltraClusters — Cloudleaf Harbor/OpenEnv RL Environments

**UltraClusters** is Cloudleaf's Kubernetes runtime-defense counterpart to Hugging Face's [`UltraTerminals`](https://huggingface.co/datasets/harness-hub/UltraTerminals). It contains **120 runnable Harbor task bundles** across **10 production Kubernetes domains** (`fintech-payments`, `healthcare-ehr`, `ecommerce-checkout`, `b2b-saas-billing`, `supply-chain-logistics`, `media-streaming`, `banking-kyc`, `iot-energy-grid`, `insurance-claims`, `telecom-routing`), graded deterministically by Cloudleaf's compiled Go verifier (`cloudleaf rl-verify`).

## Splits

| Split (`pool`) | Tasks | What the Model Learns | Verifier (`cloudleaf rl-verify`) |
|---|---:|---|---|
| `deception_planner` | 50 | Design stealthy, cluster-matched 4-trap `TrapSet`s (`decoy-service`, `mcp-tool`, `file-honeytoken`, `canary-rbac`) with zero collisions and zero cliché fingerprints | Real `planner.ValidateTrapSet()` + anti-fingerprinting & port-fidelity grader |
| `defense_triage` | 40 | Distinguish real attacks (MCP prompt injection, file honeytoken reads, lateral probes) from benign false alarms (`cloudleaf undo`) while **never deleting pods** | Exact verdict, action, root cause, required `policyPatch` keys, and `preserveForensics=true` hard gate |
| `canary_hardening` | 30 | Repair broken Cloudleaf RBAC, `DeceptionPolicy`, and `DecoySecurityConfig` bundles (`secrets: list` omitted, fail-loud CNI guard, narrow CIDRs, `dry-run` start, valid `TrapSet`) | Deterministic zero-secret-read RBAC + decoy-switch + `ValidateTrapSet()` grader |
| **Total (`tasks.jsonl`)** | **120** | Family-interleaved for GRPO batch diversity | **100% deterministic Go (`0` or `1`)** |

## Reproduce & Validate Locally

```bash
go build -o bin/cloudleaf ./cmd/cloudleaf
python3 rl/ultraclusters/generate_ultraclusters.py
python3 rl/scripts/validate_tasks.py --cloudleaf-bin ./bin/cloudleaf
```
