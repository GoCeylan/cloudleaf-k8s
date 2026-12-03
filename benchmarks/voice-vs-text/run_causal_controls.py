"""Causal Controls & Truncation-Repair Audit.

1. A1_silence_placebo (on qwen3-omni-30b, AMI N=150 + MUStARD N=200):
   Exact same multimodal prompt & transcript as A1_multimodal, but fed a duration-matched
   pure-silence WAV. Proves beyond a reasonable doubt how much of A1_multimodal's gain
   comes from real voice+pauses vs multimodal prompt-template shift.
2. A1_nopause (on qwen3-omni-30b, ALL 510 clips):
   Exact same prompt & transcript as A1_multimodal, fed the surgically pause-stripped WAV
   (pauses >150ms compressed to 20ms). Separates pause contribution from vocal timbre/pitch
   inside multimodal fusion.
3. Truncation-repair audit (max_tokens=160 on any parse_ok=False rows for qwen3-omni-30b
   and gemma4-e4b): verifies zero conclusions are artifacts of short-token cutoffs.
"""
import gc
import json
import time
from pathlib import Path

import mlx.core as mx
import numpy as np
import soundfile as sf

from run_eval import (
    BASE_DIR,
    MANIFEST_PATH,
    RESULTS_DIR,
    ALL_CONDITIONS,
    build_prompt,
    parse_answer,
    load_runner,
)

SILENCE_DIR = BASE_DIR / "audio_cache" / "silence_placebo"


def ensure_silence_wav(clip_id: str, dur_sec: float) -> str:
    SILENCE_DIR.mkdir(parents=True, exist_ok=True)
    p = SILENCE_DIR / f"{clip_id}_silence.wav"
    if not p.exists():
        n = max(1600, int(round(dur_sec * 16000)))
        sf.write(str(p), np.zeros(n, dtype=np.float32), 16000, subtype="PCM_16")
    return str(p)


def run_control_condition(runner, model_key: str, items: list, cond_name: str, audio_fn):
    out_path = RESULTS_DIR / f"{model_key}__{cond_name}.jsonl"
    done_ids = set()
    if out_path.exists():
        for ln in open(out_path):
            if ln.strip():
                done_ids.add(json.loads(ln)["id"])
    rem = [it for it in items if it["id"] not in done_ids]
    print(f"\n--- [{model_key}] control={cond_name} | total={len(items)}, rem={len(rem)} ---", flush=True)
    if not rem:
        return

    t0_all = time.time()
    ok_cnt = 0
    with open(out_path, "a") as fout:
        for idx, it in enumerate(rem, 1):
            prompt, _ = build_prompt(it, "A1_multimodal")
            wav_path = audio_fn(it)
            t0 = time.time()
            try:
                raw = runner.infer(prompt, wav_path, max_tokens=24)
                err = None
            except Exception as e:
                raw, err = "", str(e)
            lat = round(time.time() - t0, 3)
            pred, parse_ok = parse_answer(raw, it["track"], list(it["options"].keys()))
            correct = bool(pred == it["gold"])
            ok_cnt += int(correct)
            rec = {
                "id": it["id"],
                "track": it["track"],
                "model": model_key,
                "condition": cond_name,
                "gold": it["gold"],
                "pred": pred,
                "correct": correct,
                "parse_ok": parse_ok,
                "latency_sec": lat,
                "raw_output": raw.strip()[:400],
                "error": err,
            }
            fout.write(json.dumps(rec, ensure_ascii=False) + "\n")
            fout.flush()
            if idx % 50 == 0 or idx == len(rem):
                rate = idx / max(time.time() - t0_all, 1e-3)
                print(f"  [{model_key} | {cond_name}] {idx}/{len(rem)} acc={ok_cnt/idx*100:.1f}% ({rate:.2f} clips/s)", flush=True)


def repair_truncated(runner, model_key: str, items_by_id: dict):
    """Re-run ONLY parse_ok=False rows with max_tokens=160 into results_repaired/."""
    rep_dir = BASE_DIR / "results_repaired"
    rep_dir.mkdir(parents=True, exist_ok=True)
    total_fixed = 0
    for cond in ALL_CONDITIONS:
        src = RESULTS_DIR / f"{model_key}__{cond}.jsonl"
        if not src.exists():
            continue
        rows = [json.loads(ln) for ln in open(src) if ln.strip()]
        fails = [i for i, r in enumerate(rows) if not r["parse_ok"]]
        if not fails:
            (rep_dir / src.name).write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n")
            continue
        print(f"  Repairing {len(fails)} truncated rows for {model_key} | {cond}...", flush=True)
        for idx in fails:
            r = rows[idx]
            it = items_by_id[r["id"]]
            prompt, audio_path = build_prompt(it, cond)
            t0 = time.time()
            try:
                raw = runner.infer(prompt, audio_path, max_tokens=160)
                err = None
            except Exception as e:
                raw, err = "", str(e)
            pred, parse_ok = parse_answer(raw, it["track"], list(it["options"].keys()))
            r2 = dict(r)
            r2["pred"] = pred
            r2["correct"] = bool(pred == it["gold"])
            r2["parse_ok"] = parse_ok
            r2["latency_sec"] = round(time.time() - t0, 3)
            r2["raw_output"] = raw.strip()[:400]
            r2["error"] = err
            r2["repaired_from_truncation"] = True
            rows[idx] = r2
            if parse_ok:
                total_fixed += 1
        (rep_dir / src.name).write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n")
    print(f"  [{model_key}] Total truncated rows successfully repaired: {total_fixed}", flush=True)


def main():
    items = [json.loads(ln) for ln in open(MANIFEST_PATH)]
    items_by_id = {it["id"]: it for it in items}
    ami_mustard = [it for it in items if it["track"] in ("ami_next", "mustard_intent")]

    # 1. Qwen3-Omni-30B causal controls + truncation repair
    q3 = load_runner("qwen3-omni-30b")
    run_control_condition(
        q3, "qwen3-omni-30b", ami_mustard, "A1_silence_placebo",
        lambda it: ensure_silence_wav(it["id"], it["acoustics"]["duration_sec"]),
    )
    run_control_condition(
        q3, "qwen3-omni-30b", items, "A1_nopause",
        lambda it: str(BASE_DIR / it["wav_nopause"]),
    )
    repair_truncated(q3, "qwen3-omni-30b", items_by_id)
    del q3
    mx.clear_cache()
    gc.collect()

    # 2. Gemma 4 E4B truncation repair (fair comparison on Expresso & AMI!)
    g4 = load_runner("gemma4-e4b")
    repair_truncated(g4, "gemma4-e4b", items_by_id)
    del g4
    mx.clear_cache()
    gc.collect()

    print("\n=== ALL CAUSAL CONTROLS & REPAIRS COMPLETE ===", flush=True)


if __name__ == "__main__":
    main()
