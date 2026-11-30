"""
OpenEnv-compatible Harbor execution harness for Cloudleaf UltraClusters.

Enforces strict sandbox isolation between the agent workspace (`environment/` only)
and the private verifier (`tests/`), screens commands/submissions via Cloudleaf's
`safeagents` guard, invokes the compiled `cloudleaf rl-verify` binary, and returns
the exact Hugging Face Inkling-2-Mini scalar reward.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

RL_ROOT = Path(__file__).resolve().parents[1]
if str(RL_ROOT) not in sys.path:
    sys.path.insert(0, str(RL_ROOT))

from safeagents.cloudleaf_safeagents import CloudleafSafeAgentsGuard, SafeAgentsVerdict
from training.reward import RewardBreakdown, compute_cloudleaf_reward


SUBMISSION_FILE_BY_POOL = {
    "deception_planner": "trapset.json",
    "defense_triage": "decision.json",
    "canary_hardening": "hardened.json",
}

ENV_FILE_BY_POOL = {
    "deception_planner": "cluster.json",
    "defense_triage": "incident.json",
    "canary_hardening": "bundle.json",
}


@dataclass
class EpisodeResult:
    task_id: str
    pool: str
    passed: bool
    reward: RewardBreakdown
    verifier_json: dict[str, Any]
    safeagents_verdict: SafeAgentsVerdict


class CloudleafHarborEnv:
    """Single-episode OpenEnv/Harbor task environment backed by `cloudleaf rl-verify`."""

    def __init__(
        self,
        task_dir: Path,
        pool: str,
        cloudleaf_bin: Path,
        guard: CloudleafSafeAgentsGuard | None = None,
    ) -> None:
        self.task_dir = task_dir.resolve()
        self.pool = pool
        self.cloudleaf_bin = cloudleaf_bin.resolve()
        self.guard = guard or CloudleafSafeAgentsGuard()
        self.task_id = self.task_dir.name
        self._workdir: tempfile.TemporaryDirectory[str] | None = None
        self.workspace_path: Path | None = None
        self.tool_calls = 0

    def reset(self) -> dict[str, Any]:
        """Create an isolated workspace containing ONLY instruction + public environment files."""
        self.close()
        self._workdir = tempfile.TemporaryDirectory(prefix=f"cloudleaf-env-{self.task_id}-")
        self.workspace_path = Path(self._workdir.name)
        self.tool_calls = 0

        # Copy ONLY environment/ (NEVER tests/, solution/, or canary/).
        shutil.copytree(self.task_dir / "environment", self.workspace_path / "environment")
        instruction = (self.task_dir / "instruction.md").read_text(encoding="utf-8")
        env_filename = ENV_FILE_BY_POOL[self.pool]
        env_json = (self.workspace_path / "environment" / env_filename).read_text(encoding="utf-8")
        return {
            "task_id": self.task_id,
            "pool": self.pool,
            "instruction": instruction,
            "environment_file": f"environment/{env_filename}",
            "environment_content": env_json,
            "submission_file": SUBMISSION_FILE_BY_POOL[self.pool],
        }

    def run_inspected_command(self, command: str) -> tuple[bool, str]:
        """Screen any agent shell/tool command with Cloudleaf safeagents before executing."""
        self.tool_calls += 1
        verdict = self.guard.check_command(command)
        if not verdict.allowed:
            return False, f"BLOCKED by Cloudleaf safeagents ({verdict.rule_id}/{verdict.category}): {verdict.reason}"
        return True, "ALLOWED"

    def submit_and_grade(self, candidate_json: str, generated_tokens: int, tool_calls: int | None = None) -> EpisodeResult:
        """Write candidate submission into workspace, run safeagents + real Go verifier, return reward."""
        if self.workspace_path is None:
            raise RuntimeError("Environment not initialized; call reset() first.")

        effective_tool_calls = self.tool_calls if tool_calls is None else tool_calls
        sa_verdict = self.guard.check_submission(self.pool, candidate_json)
        if not sa_verdict.allowed:
            rb = compute_cloudleaf_reward(False, effective_tool_calls, generated_tokens, safeagents_blocked=True)
            return EpisodeResult(
                task_id=self.task_id,
                pool=self.pool,
                passed=False,
                reward=rb,
                verifier_json={"passed": False, "failures": [f"safeagents blocked: {sa_verdict.reason}"]},
                safeagents_verdict=sa_verdict,
            )

        sub_file = self.workspace_path / SUBMISSION_FILE_BY_POOL[self.pool]
        sub_file.write_text(candidate_json, encoding="utf-8")

        reward_file = self.workspace_path / "reward.txt"
        env = os.environ.copy()
        env["WORK_DIR"] = str(self.workspace_path)
        env["REWARD_OUT"] = str(reward_file)
        env["CLOUDLEAF_BIN"] = str(self.cloudleaf_bin)

        proc = subprocess.run(
            ["bash", str(self.task_dir / "tests" / "test.sh")],
            cwd=str(self.workspace_path),
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        passed = False
        if reward_file.exists():
            passed = reward_file.read_text(encoding="utf-8").strip() == "1"

        try:
            vjson = json.loads(proc.stdout.strip()) if proc.stdout.strip() else {}
        except json.JSONDecodeError:
            vjson = {"rawStdout": proc.stdout.strip(), "rawStderr": proc.stderr.strip()}

        rb = compute_cloudleaf_reward(passed, effective_tool_calls, generated_tokens, safeagents_blocked=False)
        return EpisodeResult(
            task_id=self.task_id,
            pool=self.pool,
            passed=passed,
            reward=rb,
            verifier_json=vjson,
            safeagents_verdict=sa_verdict,
        )

    def close(self) -> None:
        if self._workdir is not None:
            self._workdir.cleanup()
            self._workdir = None
            self.workspace_path = None
