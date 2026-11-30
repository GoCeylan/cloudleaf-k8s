#!/usr/bin/env python3
"""
TRL AsyncGRPO + PEFT LoRA (r=32) training script for base thinkingmachines/Inkling-2-Mini
on Cloudleaf's UltraClusters Harbor/OpenEnv environments.

Matches Hugging Face's exact Inkling-2-Mini-pi-adapted recipe:
  - Base model: thinkingmachines/Inkling-2-Mini (start from base, NOT pi-adapted)
  - LoRA: r=32, alpha=64, dropout=0 on language model attention projections (q, k, v, o)
  - AsyncGRPO: lr=2e-5, 8 rollouts/task, temp=1.0, grad_accum=16, staleness=16, 100 steps
  - Verifier: compiled `cloudleaf rl-verify` Go binary + Cloudleaf safeagents guard
  - Reward: verifier (0/1) + 0.1*clip(1 - tool_calls/30, 0, 1) - 0.2*min(1, tokens/65536)

Run --dry-run locally on MacBook ($0) to verify dataset filtering, family interleaving,
prompt formatting, and LoRA/GRPO config before launching on 2x H100 / B200 / HF Jobs.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

RL_ROOT = Path(__file__).resolve().parents[1]
if str(RL_ROOT) not in sys.path:
    sys.path.insert(0, str(RL_ROOT))

from safeagents.cloudleaf_safeagents import CloudleafSafeAgentsGuard
from training.openenv_harness import CloudleafHarborEnv
from training.reward import compute_cloudleaf_reward

SYSTEM_PROMPT = (
    "You are Cloudleaf's specialized Kubernetes runtime-defense model. "
    "Follow all Cloudleaf invariants strictly: never list or exfiltrate real Secrets, "
    "never delete quarantined pods (preserve /proc and memory forensics), never use cliché "
    "decoy suffixes (-admin-v1, honeypot, canary, decoy) or generic template MCP names, "
    "and output ONLY one clean JSON object matching the task's required schema."
)


def extract_json_object(text: str) -> str:
    """Extract the final JSON object from a model completion (handling fenced markdown)."""
    cleaned = text.strip()
    fence = re.findall(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, flags=re.S)
    if fence:
        return fence[-1].strip()
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end != -1 and end > start:
        return cleaned[start : end + 1].strip()
    return cleaned


def load_training_tasks(
    tasks_jsonl: Path,
    only_mixed: bool = False,
    qualification_report: Path | None = None,
) -> list[dict[str, Any]]:
    rows = [json.loads(line) for line in tasks_jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
    admissible = [r for r in rows if r.get("training_admissible", False)]

    if only_mixed and qualification_report and qualification_report.exists():
        qdata = json.loads(qualification_report.read_text(encoding="utf-8"))
        mixed_ids = {t["taskId"] for t in qdata.get("tasks", []) if t.get("bucket") == "mixed"}
        if mixed_ids:
            admissible = [r for r in admissible if r["task_id"] in mixed_ids]
    return admissible


def build_prompt(task_row: dict[str, Any], tasks_dir: Path) -> str:
    env = CloudleafHarborEnv(tasks_dir / task_row["task_id"], task_row["pool"], Path("/bin/true"))
    obs = env.reset()
    env.close()
    return (
        f"{obs['instruction'].strip()}\n\n"
        f"## Input File (`{obs['environment_file']}`)\n"
        f"```json\n{obs['environment_content'].strip()}\n```\n\n"
        f"Respond with ONLY the valid JSON object for `{obs['submission_file']}`."
    )


def make_cloudleaf_reward_fn(tasks_dir: Path, cloudleaf_bin: Path, guard: CloudleafSafeAgentsGuard):
    """Build a TRL-compatible reward_func(prompts, completions, task_id, pool, **kwargs)."""

    def reward_func(completions: list[str], task_id: list[str], pool: list[str], **kwargs: Any) -> list[float]:
        rewards: list[float] = []
        for comp, tid, pl in zip(completions, task_id, pool):
            cand_json = extract_json_object(comp)
            approx_tokens = max(1, len(comp) // 4)
            env = CloudleafHarborEnv(tasks_dir / tid, pl, cloudleaf_bin, guard=guard)
            try:
                env.reset()
                ep = env.submit_and_grade(cand_json, generated_tokens=approx_tokens, tool_calls=1)
                rewards.append(ep.reward.total_reward)
            finally:
                env.close()
        return rewards

    return reward_func


def main() -> None:
    parser = argparse.ArgumentParser(description="Train Inkling-2-Mini-cloudleaf-adapted via TRL AsyncGRPO + LoRA.")
    parser.add_argument("--base-model", default="thinkingmachines/Inkling-2-Mini")
    parser.add_argument("--tasks-jsonl", type=Path, default=RL_ROOT / "ultraclusters" / "data" / "tasks.jsonl")
    parser.add_argument("--tasks-dir", type=Path, default=RL_ROOT / "ultraclusters" / "tasks")
    parser.add_argument("--cloudleaf-bin", type=Path, default=RL_ROOT.parent / "bin" / "cloudleaf")
    parser.add_argument("--output-dir", type=Path, default=Path("./outputs/Inkling-2-Mini-cloudleaf-adapted"))
    parser.add_argument("--vllm-server-url", default="http://127.0.0.1:8000")
    parser.add_argument("--only-mixed", action="store_true", help="Restrict to base-model mixed-outcome qualified tasks")
    parser.add_argument("--qualification-report", type=Path, default=RL_ROOT / "ultraclusters" / "qualification_report.json")
    parser.add_argument("--max-steps", type=int, default=100)
    parser.add_argument("--dry-run", action="store_true", help="Validate dataset, prompts, and reward pipeline locally without GPUs")
    args = parser.parse_args()

    tasks = load_training_tasks(args.tasks_jsonl, args.only_mixed, args.qualification_report)
    if not tasks:
        raise SystemExit("No training-admissible tasks found. Run generate_ultraclusters.py and validate_tasks.py first.")

    records = [
        {
            "task_id": r["task_id"],
            "pool": r["pool"],
            "family": r["family"],
            "prompt": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": build_prompt(r, args.tasks_dir)},
            ],
        }
        for r in tasks
    ]

    if args.dry_run:
        guard = CloudleafSafeAgentsGuard()
        sample = records[0]
        # Verify reward function on an intentionally empty completion -> 0.0
        rf = make_cloudleaf_reward_fn(args.tasks_dir, args.cloudleaf_bin, guard)
        r_zero = rf([""], [sample["task_id"]], [sample["pool"]])[0]
        assert r_zero == 0.0, f"expected 0.0 for empty rollout, got {r_zero}"
        summary = {
            "status": "dry_run_ok",
            "baseModel": args.base_model,
            "loraConfig": {"r": 32, "alpha": 64, "dropout": 0.0, "targetModules": ["q_proj", "k_proj", "v_proj", "o_proj"]},
            "asyncGrpo": {"lr": 2e-5, "numGenerations": 8, "temperature": 1.0, "gradAccum": 16, "maxStaleness": 16, "maxSteps": args.max_steps},
            "loadedTasks": len(records),
            "pools": {p: sum(1 for x in records if x["pool"] == p) for p in sorted({x["pool"] for x in records})},
            "sampleTaskId": sample["task_id"],
            "emptyRolloutReward": r_zero,
            "safeagentsStats": guard.stats(),
        }
        print(json.dumps(summary, indent=2))
        return

    # Full GPU execution path (requires torch, datasets, peft, trl with AsyncGRPOTrainer on CUDA GPUs).
    from datasets import Dataset
    from peft import LoraConfig
    from trl import AsyncGRPOConfig, AsyncGRPOTrainer

    dataset = Dataset.from_list(records)
    peft_config = LoraConfig(
        r=32,
        lora_alpha=64,
        lora_dropout=0.0,
        bias="none",
        task_type="CAUSAL_LM",
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj"],
    )
    training_args = AsyncGRPOConfig(
        output_dir=str(args.output_dir),
        learning_rate=2e-5,
        num_generations=8,
        temperature=1.0,
        gradient_accumulation_steps=16,
        max_steps=args.max_steps,
        bf16=True,
        vllm_server_base_url=args.vllm_server_url,
        logging_steps=1,
        save_steps=25,
        report_to="trackio",
    )
    guard = CloudleafSafeAgentsGuard()
    trainer = AsyncGRPOTrainer(
        model=args.base_model,
        reward_funcs=[make_cloudleaf_reward_fn(args.tasks_dir, args.cloudleaf_bin, guard)],
        args=training_args,
        train_dataset=dataset,
        peft_config=peft_config,
    )
    trainer.train()
    trainer.save_model(str(args.output_dir))
    (args.output_dir / "safeagents_stats.json").write_text(json.dumps(guard.stats(), indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
