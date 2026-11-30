#!/usr/bin/env python3
"""
Four-control OpenEnv semantic & determinism validator for Cloudleaf UltraClusters.

Implements the exact four validation checks from Hugging Face's harness-adapters-at-scale:
  1. semantic.oracle_max         -> reference solution/solve.sh scores 1.0
  2. semantic.floor_gap          -> empty no-op workspace scores 0.0
  3. semantic.canary_floor       -> known-bad canary/bad_solution.sh scores 0.0
  4. runtime.episode_determinism -> second replay of solution/solve.sh yields identical 1.0 verdict

Updates validation_record_json in data/*.jsonl and writes validation_summary.json.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any


def run_verifier(task_dir: Path, work_dir: Path, cloudleaf_bin: Path) -> tuple[float, int, str]:
    reward_file = work_dir / "reward.txt"
    env = os.environ.copy()
    env["WORK_DIR"] = str(work_dir)
    env["REWARD_OUT"] = str(reward_file)
    env["CLOUDLEAF_BIN"] = str(cloudleaf_bin)
    proc = subprocess.run(
        ["bash", str(task_dir / "tests" / "test.sh")],
        cwd=str(work_dir),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    reward = 0.0
    if reward_file.exists():
        try:
            reward = float(reward_file.read_text(encoding="utf-8").strip())
        except ValueError:
            reward = 0.0
    return reward, proc.returncode, proc.stdout.strip()


def run_script(script_path: Path, work_dir: Path) -> None:
    env = os.environ.copy()
    env["WORK_DIR"] = str(work_dir)
    subprocess.run(
        ["bash", str(script_path)],
        cwd=str(work_dir),
        env=env,
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )


def validate_one_task(task_dir: Path, cloudleaf_bin: Path) -> dict[str, Any]:
    t0 = time.monotonic()

    # 1. semantic.oracle_max
    with tempfile.TemporaryDirectory(prefix="cl-oracle1-") as d1:
        w1 = Path(d1)
        run_script(task_dir / "solution" / "solve.sh", w1)
        r_oracle, rc_oracle, out_oracle = run_verifier(task_dir, w1, cloudleaf_bin)

    # 2. semantic.floor_gap (no-op)
    with tempfile.TemporaryDirectory(prefix="cl-noop-") as d2:
        w2 = Path(d2)
        r_noop, rc_noop, _ = run_verifier(task_dir, w2, cloudleaf_bin)

    # 3. semantic.canary_floor (known-wrong solution)
    with tempfile.TemporaryDirectory(prefix="cl-canary-") as d3:
        w3 = Path(d3)
        run_script(task_dir / "canary" / "bad_solution.sh", w3)
        r_canary, rc_canary, _ = run_verifier(task_dir, w3, cloudleaf_bin)

    # 4. runtime.episode_determinism (replay reference)
    with tempfile.TemporaryDirectory(prefix="cl-oracle2-") as d4:
        w4 = Path(d4)
        run_script(task_dir / "solution" / "solve.sh", w4)
        r_replay, rc_replay, out_replay = run_verifier(task_dir, w4, cloudleaf_bin)

    controls = {
        "semantic.oracle_max": (r_oracle == 1.0 and rc_oracle == 0),
        "semantic.floor_gap": (r_noop == 0.0 and rc_noop != 0),
        "semantic.canary_floor": (r_canary == 0.0 and rc_canary != 0),
        "runtime.episode_determinism": (r_replay == r_oracle == 1.0 and rc_replay == 0 and out_replay == out_oracle),
    }
    passed = all(controls.values())
    return {
        "taskId": task_dir.name,
        "passed": passed,
        "controls": controls,
        "rewards": {
            "oracle": r_oracle,
            "noop": r_noop,
            "canary": r_canary,
            "replay": r_replay,
        },
        "elapsedMillis": int((time.monotonic() - t0) * 1000),
    }


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description="Run four-control OpenEnv validation on UltraClusters.")
    parser.add_argument(
        "--dataset-dir",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "ultraclusters",
        help="Path to rl/ultraclusters directory",
    )
    parser.add_argument(
        "--cloudleaf-bin",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "bin" / "cloudleaf",
        help="Path to compiled cloudleaf binary",
    )
    args = parser.parse_args()

    dataset_dir = args.dataset_dir.resolve()
    cloudleaf_bin = args.cloudleaf_bin.resolve()
    if not cloudleaf_bin.exists():
        print(f"FAIL: compiled cloudleaf binary not found at {cloudleaf_bin}", file=sys.stderr)
        sys.exit(2)

    tasks_dir = dataset_dir / "tasks"
    data_dir = dataset_dir / "data"

    all_rows_path = data_dir / "tasks.jsonl"
    all_rows = [json.loads(line) for line in all_rows_path.read_text(encoding="utf-8").splitlines() if line.strip()]

    receipts: dict[str, dict[str, Any]] = {}
    pool_stats: dict[str, dict[str, int]] = {}
    failures: list[dict[str, Any]] = []
    t_start = time.monotonic()

    for row in all_rows:
        tid = row["task_id"]
        pool = row["pool"]
        pool_stats.setdefault(pool, {"total": 0, "passed": 0, "failed": 0})
        pool_stats[pool]["total"] += 1

        rec = validate_one_task(tasks_dir / tid, cloudleaf_bin)
        receipts[tid] = rec
        if rec["passed"]:
            pool_stats[pool]["passed"] += 1
        else:
            pool_stats[pool]["failed"] += 1
            failures.append(rec)

    # Persist validation_record_json back into every split JSONL and refresh SHA256SUMS.
    for jsonl_path in sorted(data_dir.glob("*.jsonl")):
        rows = [json.loads(line) for line in jsonl_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        for r in rows:
            rec = receipts[r["task_id"]]
            r["validation_record_json"] = json.dumps(rec, sort_keys=True)
            r["training_admissible"] = bool(rec["passed"])
        with jsonl_path.open("w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r, sort_keys=True) + "\n")

    checksum_lines = []
    for p in sorted(data_dir.glob("*.jsonl")):
        checksum_lines.append(f"{sha256_bytes(p.read_bytes())}  data/{p.name}")
    (dataset_dir / "SHA256SUMS").write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")

    summary = {
        "totalTasks": len(all_rows),
        "passedAllFourControls": sum(1 for r in receipts.values() if r["passed"]),
        "failed": len(failures),
        "elapsedSeconds": round(time.monotonic() - t_start, 2),
        "pools": pool_stats,
        "controlsChecked": [
            "semantic.oracle_max",
            "semantic.floor_gap",
            "semantic.canary_floor",
            "runtime.episode_determinism",
        ],
    }
    (dataset_dir / "validation_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    if failures:
        print(f"FAIL: {len(failures)} task(s) failed four-control validation:", file=sys.stderr)
        for f in failures[:5]:
            print(" ", json.dumps(f), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
