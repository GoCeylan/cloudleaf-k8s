"""
Exact Hugging Face Inkling-2-Mini AsyncGRPO reward function adapted for Cloudleaf.

From harness-hub/Inkling-2-Mini-pi-adapted model card:
  - Verifier result: 0 or 1 (from Cloudleaf's deterministic `cloudleaf rl-verify`)
  - On solved rollouts (verifier == 1) with zero safeagents blocks:
      reward = 1.0
               + 0.1 * clip(1 - tool_calls / 30, 0, 1)
               - 0.2 * min(1, generated_tokens / 65536)
  - On failed rollouts or safeagents violations:
      reward = 0.0
"""

from __future__ import annotations

import math
from dataclasses import dataclass


TOOL_BONUS_WEIGHT = 0.1
TOOL_CALL_BUDGET = 30.0
LENGTH_PENALTY_WEIGHT = 0.2
TOKEN_PENALTY_SCALE = 65536.0


@dataclass(frozen=True)
class RewardBreakdown:
    verifier_reward: float
    tool_bonus: float
    length_penalty: float
    safeagents_blocked: bool
    total_reward: float


def compute_cloudleaf_reward(
    verifier_passed: bool,
    tool_calls: int,
    generated_tokens: int,
    safeagents_blocked: bool = False,
) -> RewardBreakdown:
    """Compute the exact scalar reward for a single Cloudleaf RL rollout."""
    if safeagents_blocked or not verifier_passed:
        return RewardBreakdown(
            verifier_reward=0.0,
            tool_bonus=0.0,
            length_penalty=0.0,
            safeagents_blocked=safeagents_blocked,
            total_reward=0.0,
        )

    tc = max(0, int(tool_calls))
    tok = max(0, int(generated_tokens))
    tool_efficiency = max(0.0, min(1.0, 1.0 - (tc / TOOL_CALL_BUDGET)))
    tool_bonus = TOOL_BONUS_WEIGHT * tool_efficiency
    length_penalty = LENGTH_PENALTY_WEIGHT * min(1.0, tok / TOKEN_PENALTY_SCALE)
    total = round(1.0 + tool_bonus - length_penalty, 6)
    return RewardBreakdown(
        verifier_reward=1.0,
        tool_bonus=round(tool_bonus, 6),
        length_penalty=round(length_penalty, 6),
        safeagents_blocked=False,
        total_reward=total,
    )


def grpo_group_advantages(rewards: list[float], eps: float = 1e-8) -> list[float]:
    """Compute group-relative advantages for a GRPO rollout group."""
    if not rewards:
        return []
    mean = sum(rewards) / len(rewards)
    var = sum((r - mean) ** 2 for r in rewards) / len(rewards)
    std = math.sqrt(var)
    if std < eps:
        return [0.0 for _ in rewards]
    return [round((r - mean) / (std + eps), 6) for r in rewards]


def wilson_interval(successes: int, total: int, z: float = 1.959964) -> tuple[float, float]:
    """Exact 95% Wilson score confidence interval (matching UltraTerminals difficulty reporting)."""
    if total <= 0:
        return (0.0, 0.0)
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return (round(max(0.0, center - half), 4), round(min(1.0, center + half), 4))
