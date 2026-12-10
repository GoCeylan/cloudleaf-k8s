#!/usr/bin/env python3
"""
Live Base-Model Difficulty Qualification for Cloudleaf UltraClusters.

Mirrors Hugging Face's harness-adapters-at-scale / UltraTerminals pre-training
qualification step: runs k=4 rollouts per task at temperature=1.0 against live
base `inkling-2-mini` (via local Ollama or any OpenAI-compatible server), grades
every rollout with Cloudleaf's compiled `bin/cloudleaf rl-verify` binary +
`cloudleaf_safeagents` + exact HF reward function, and classifies each task as:
  - all_pass  (k/k solved)
  - mixed     (1..k-1 solved -> highest GRPO learning signal)
  - all_fail  (0/k solved)
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

RL_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = RL_ROOT.parent
if str(RL_ROOT) not in sys.path:
    sys.path.insert(0, str(RL_ROOT))

from safeagents.cloudleaf_safeagents import CloudleafSafeAgentsGuard
from training.openenv_harness import CloudleafHarborEnv
from training.reward import grpo_group_advantages, wilson_interval
from training.train_async_grpo import SYSTEM_PROMPT, build_prompt, extract_json_object


def call_chat_completion(
    base_url: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    temperature: float,
    max_tokens: int,
    timeout_sec: int,
    reasoning_effort: str = "",
) -> tuple[str, int, int, str | None]:
    url = base_url.rstrip("/") + "/v1/chat/completions"
    payload: dict[str, Any] = {
        "model": model,
        "temperature": temperature,
        "max_tokens": max_tokens,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    if reasoning_effort:
        payload["reasoning_effort"] = reasoning_effort
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        return "", 0, int((time.monotonic() - t0) * 1000), str(exc)

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    choice = (body.get("choices") or [{}])[0]
    msg = choice.get("message") or {}
    content = msg.get("content") or ""
    usage = body.get("usage") or {}
    comp_tokens = int(usage.get("completion_tokens") or max(1, len(content) // 4))
    return content, comp_tokens, elapsed_ms, None


def select_stratified_tasks(tasks_jsonl: Path, per_pool: int) -> list[dict[str, Any]]:
    rows = [json.loads(line) for line in tasks_jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
    selected: list[dict[str, Any]] = []
    for pool in ("deception_planner", "defense_triage", "canary_hardening"):
        pool_rows = [r for r in rows if r["pool"] == pool and r.get("training_admissible", True)]
        # Pick spread across distinct variants & distinct domain families
        picks = []
        seen_families: set[str] = set()
        stride = max(1, (len(pool_rows) // max(1, per_pool)) + 1)
        idx = 0
        for _ in range(len(pool_rows) * 2):
            if len(picks) >= min(per_pool, len(pool_rows)):
                break
            cand = pool_rows[idx % len(pool_rows)]
            if cand["family"] not in seen_families and cand not in picks:
                picks.append(cand)
                seen_families.add(cand["family"])
            idx += stride
        selected.extend(picks)
    return selected


def main() -> None:
    parser = argparse.ArgumentParser(description="Run base Inkling-2-Mini difficulty qualification on UltraClusters.")
    parser.add_argument("--base-url", default="http://127.0.0.1:11434")
    parser.add_argument("--model", default="inkling-2-mini")
    parser.add_argument("--per-pool", type=int, default=4, help="Tasks per pool (default 4 -> 12 tasks total)")
    parser.add_argument("--attempts", type=int, default=4, help="Rollouts per task (default 4)")
    parser.add_argument("--temperature", type=float, default=1.0, help="HF rollout temperature (default 1.0)")
    parser.add_argument("--reasoning-effort", default="", help="Optional reasoning_effort (e.g. none, low, high)")
    parser.add_argument("--max-tokens", type=int, default=4096)
    parser.add_argument("--timeout-sec", type=int, default=180)
    parser.add_argument("--cloudleaf-bin", type=Path, default=REPO_ROOT / "bin" / "cloudleaf")
    parser.add_argument("--tasks-jsonl", type=Path, default=RL_ROOT / "ultraclusters" / "data" / "tasks.jsonl")
    parser.add_argument("--tasks-dir", type=Path, default=RL_ROOT / "ultraclusters" / "tasks")
    parser.add_argument("--out", type=Path, default=RL_ROOT / "ultraclusters" / "qualification_report.json")
    args = parser.parse_args()

    selected = select_stratified_tasks(args.tasks_jsonl, args.per_pool)
    guard = CloudleafSafeAgentsGuard()
    task_reports: list[dict[str, Any]] = []
    pool_summary: dict[str, dict[str, Any]] = {}
    t_all = time.monotonic()

    print(
        f"Qualifying base {args.model} on {len(selected)} UltraClusters tasks "
        f"({args.attempts} rollouts/task = {len(selected) * args.attempts} live rollouts, temp={args.temperature})...",
        flush=True,
    )

    for idx, row in enumerate(selected, start=1):
        tid = row["task_id"]
        pool = row["pool"]
        family = row["family"]
        prompt = build_prompt(row, args.tasks_dir)

        attempts_out: list[dict[str, Any]] = []
        rewards: list[float] = []
        solved = 0
        valid_attempts = 0
        errors = 0

        for k in range(1, args.attempts + 1):
            raw_text, comp_tokens, elapsed_ms, err = call_chat_completion(
                args.base_url,
                args.model,
                SYSTEM_PROMPT,
                prompt,
                args.temperature,
                args.max_tokens,
                args.timeout_sec,
                args.reasoning_effort,
            )
            if err is not None:
                errors += 1
                rewards.append(0.0)
                attempts_out.append(
                    {
                        "attempt": k,
                        "passed": False,
                        "reward": 0.0,
                        "completionTokens": 0,
                        "elapsedMillis": elapsed_ms,
                        "error": err,
                    }
                )
                print(f"  [{idx}/{len(selected)}] {tid} try {k}/{args.attempts}: ERROR ({err})", flush=True)
                continue

            valid_attempts += 1
            cand_json = extract_json_object(raw_text)
            env = CloudleafHarborEnv(args.tasks_dir / tid, pool, args.cloudleaf_bin, guard=guard)
            try:
                env.reset()
                ep = env.submit_and_grade(cand_json, generated_tokens=comp_tokens, tool_calls=1)
            finally:
                env.close()

            if ep.passed:
                solved += 1
            rewards.append(ep.reward.total_reward)
            failures = ep.verifier_json.get("failures") or []
            attempts_out.append(
                {
                    "attempt": k,
                    "passed": ep.passed,
                    "reward": ep.reward.total_reward,
                    "safeagentsBlocked": ep.reward.safeagents_blocked,
                    "completionTokens": comp_tokens,
                    "elapsedMillis": elapsed_ms,
                    "failures": failures[:3],
                }
            )
            status = "PASS" if ep.passed else f"FAIL ({failures[0][:70] if failures else 'invalid'})"
            print(
                f"  [{idx}/{len(selected)}] {tid} try {k}/{args.attempts}: {status} "
                f"| reward={ep.reward.total_reward:.4f} | tokens={comp_tokens} | {elapsed_ms/1000:.1f}s",
                flush=True,
            )

        if valid_attempts == 0:
            bucket = "error_only"
        elif solved == valid_attempts:
            bucket = "all_pass"
        elif solved == 0:
            bucket = "all_fail"
        else:
            bucket = "mixed"

        adv = grpo_group_advantages(rewards)
        lo, hi = wilson_interval(solved, valid_attempts)
        mean_tokens = round(
            sum(a["completionTokens"] for a in attempts_out if "error" not in a) / max(1, valid_attempts), 1
        )
        mean_ms = round(sum(a["elapsedMillis"] for a in attempts_out) / max(1, len(attempts_out)), 1)

        task_rec = {
            "taskId": tid,
            "pool": pool,
            "family": family,
            "validAttempts": valid_attempts,
            "errors": errors,
            "solved": solved,
            "solveRate": round(solved / max(1, valid_attempts), 4),
            "wilson95": [lo, hi],
            "bucket": bucket,
            "grpoQualified": bucket == "mixed",
            "meanCompletionTokens": mean_tokens,
            "meanElapsedMillis": mean_ms,
            "groupAdvantages": adv,
            "attempts": attempts_out,
        }
        task_reports.append(task_rec)

        ps = pool_summary.setdefault(
            pool,
            {"tasks": 0, "all_pass": 0, "mixed": 0, "all_fail": 0, "error_only": 0, "solvedRollouts": 0, "validRollouts": 0, "totalTokens": 0},
        )
        ps["tasks"] += 1
        ps[bucket] += 1
        ps["solvedRollouts"] += solved
        ps["validRollouts"] += valid_attempts
        ps["totalTokens"] += sum(a["completionTokens"] for a in attempts_out if "error" not in a)

    for p, ps in pool_summary.items():
        ps["rolloutPassRate"] = round(ps["solvedRollouts"] / max(1, ps["validRollouts"]), 4)
        ps["meanCompletionTokens"] = round(ps["totalTokens"] / max(1, ps["validRollouts"]), 1)

    total_valid = sum(t["validAttempts"] for t in task_reports)
    total_solved = sum(t["solved"] for t in task_reports)
    total_tokens = sum(a["completionTokens"] for t in task_reports for a in t["attempts"] if "error" not in a)
    all_pass_n = sum(1 for t in task_reports if t["bucket"] == "all_pass")
    mixed_n = sum(1 for t in task_reports if t["bucket"] == "mixed")
    all_fail_n = sum(1 for t in task_reports if t["bucket"] == "all_fail")

    report = {
        "model": args.model,
        "baseUrl": args.base_url,
        "temperature": args.temperature,
        "attemptsPerTask": args.attempts,
        "totalTasks": len(task_reports),
        "totalRollouts": len(task_reports) * args.attempts,
        "validRollouts": total_valid,
        "solvedRollouts": total_solved,
        "overallPassRate": round(total_solved / max(1, total_valid), 4),
        "overallWilson95": list(wilson_interval(total_solved, total_valid)),
        "meanCompletionTokens": round(total_tokens / max(1, total_valid), 1),
        "buckets": {
            "all_pass": all_pass_n,
            "mixed_grpo_qualified": mixed_n,
            "all_fail": all_fail_n,
        },
        "safeagents": guard.stats(),
        "elapsedSeconds": round(time.monotonic() - t_all, 1),
        "pools": pool_summary,
        "tasks": task_reports,
    }
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("\n=== QUALIFICATION SUMMARY ===", flush=True)
    print(json.dumps({k: v for k, v in report.items() if k != "tasks"}, indent=2), flush=True)


if __name__ == "__main__":
    main()
