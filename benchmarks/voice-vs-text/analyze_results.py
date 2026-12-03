"""Rigorous statistical analysis for PROSODY-GAP (Voice+Pauses vs Text-Only).

Computes for every model x track x condition:
  - Accuracy, Macro-F1, Parse Rate, Median Latency
  - 10,000-resample paired bootstrap 95% CI on accuracy and paired deltas
  - Exact two-sided McNemar's test on every primary hypothesis pair:
      H1: A0_voice_pauses   vs T0_clean  (Raw Audio vs Raw ASR Text)
      H2: A1_multimodal     vs T0_punct  (Audio+Text vs Punctuated Text)
      H3: A2_listen_first   vs T0_punct  (Listen-Before-Predict Audio vs Punctuated Text)
      H4: A0_voice_pauses   vs A_nopause (Causal Pause Effect: Full Audio vs Pause-Stripped Audio)
      H5: T1_pause          vs T0_punct  (Pause-Tagged Text vs Punctuated Text)
      H6: A2_listen_first   vs A1_multimodal (Perception-Action Gap: CoT Scaffold vs Direct Audio)
      H7: T0_punct          vs T0_clean  (Punctuation Leakage Effect)
  - Holm-Bonferroni adjusted p-values per model x track
  - Stratified analyses:
      * Strict 5-10s subset across all tracks (esp. MUStARD n=69)
      * Pause-heavy clips (pause_ratio >= median) vs low-pause clips
      * Text-wrong (Lexically Incongruent / Paradoxical) vs Text-right clips
      * Next-move breakdown on AMI (continuation vs question_check vs pivot_hedge)
      * Illustrative verbatim wins & failure modes (with exact clip IDs and transcripts)
"""
import json
import math
from collections import defaultdict, Counter
from pathlib import Path
from typing import Dict, List, Any, Tuple

import numpy as np
from scipy import stats
from sklearn.metrics import f1_score

BASE_DIR = Path(__file__).resolve().parent
MANIFEST_PATH = BASE_DIR / "corpus_manifest.jsonl"
RESULTS_DIR = BASE_DIR / "results"
ACOUSTIC_PROBE_PATH = BASE_DIR / "results_acoustic_probe.json"
OUT_SUMMARY_PATH = BASE_DIR / "benchmark_summary.json"

CONDITIONS = [
    "T0_clean",
    "T0_punct",
    "T1_pause",
    "A0_voice_pauses",
    "A_nopause",
    "A1_multimodal",
    "A2_listen_first",
]

PRIMARY_PAIRS = [
    ("H1_audio_vs_asr", "A0_voice_pauses", "T0_clean"),
    ("H2_multimodal_vs_punct", "A1_multimodal", "T0_punct"),
    ("H3_listen_cot_vs_punct", "A2_listen_first", "T0_punct"),
    ("H4_causal_pauses_audio", "A0_voice_pauses", "A_nopause"),
    ("H5_pause_tags_text", "T1_pause", "T0_punct"),
    ("H6_perception_action_gap", "A2_listen_first", "A1_multimodal"),
    ("H7_punct_leakage", "T0_punct", "T0_clean"),
]


def cohens_h(p1: float, p2: float) -> float:
    return float(2.0 * math.asin(math.sqrt(max(0.0, min(1.0, p1)))) - 2.0 * math.asin(math.sqrt(max(0.0, min(1.0, p2)))))


def bootstrap_acc_ci(correct: np.ndarray, n_boot: int = 10000, seed: int = 42) -> Tuple[float, float]:
    rng = np.random.default_rng(seed)
    n = len(correct)
    if n == 0:
        return 0.0, 0.0
    idx = rng.integers(0, n, size=(n_boot, n))
    means = correct[idx].mean(axis=1)
    return float(np.percentile(means, 2.5)), float(np.percentile(means, 97.5))


def paired_comparison(c_a: np.ndarray, c_b: np.ndarray, n_boot: int = 10000, seed: int = 42) -> Dict[str, Any]:
    """Exact McNemar's test + 10k paired bootstrap CI on (acc_a - acc_b)."""
    n = len(c_a)
    acc_a = float(c_a.mean()) if n else 0.0
    acc_b = float(c_b.mean()) if n else 0.0
    diff = acc_a - acc_b

    # Discordant pairs: n10 = A right & B wrong, n01 = A wrong & B right
    n10 = int(np.sum((c_a == 1) & (c_b == 0)))
    n01 = int(np.sum((c_a == 0) & (c_b == 1)))
    n_disc = n10 + n01
    if n_disc == 0:
        p_mcnemar = 1.0
    else:
        p_mcnemar = float(stats.binomtest(min(n10, n01), n_disc, 0.5, alternative="two-sided").pvalue)

    rng = np.random.default_rng(seed)
    deltas = (c_a - c_b).astype(float)
    idx = rng.integers(0, n, size=(n_boot, n))
    boot_diffs = deltas[idx].mean(axis=1)
    ci_lo, ci_hi = float(np.percentile(boot_diffs, 2.5)), float(np.percentile(boot_diffs, 97.5))

    return {
        "n": n,
        "acc_a": round(acc_a, 4),
        "acc_b": round(acc_b, 4),
        "delta_pp": round(diff * 100.0, 2),
        "ci95_pp": [round(ci_lo * 100.0, 2), round(ci_hi * 100.0, 2)],
        "n10_a_wins": n10,
        "n01_b_wins": n01,
        "p_mcnemar": round(p_mcnemar, 6),
        "cohens_h": round(cohens_h(acc_a, acc_b), 4),
    }


def holm_bonferroni(pvals: Dict[str, float]) -> Dict[str, float]:
    items = sorted(pvals.items(), key=lambda x: x[1])
    m = len(items)
    adj = {}
    running_max = 0.0
    for rank, (k, p) in enumerate(items):
        val = min(1.0, p * (m - rank))
        running_max = max(running_max, val)
        adj[k] = round(running_max, 6)
    return adj


def load_predictions() -> Dict[str, Dict[str, Dict[str, Any]]]:
    """Return preds[model][condition][clip_id] = record."""
    preds = defaultdict(lambda: defaultdict(dict))
    if not RESULTS_DIR.exists():
        return preds
    for p in sorted(RESULTS_DIR.glob("*.jsonl")):
        stem = p.stem
        if "__" not in stem:
            continue
        model, cond = stem.split("__", 1)
        for ln in open(p):
            if ln.strip():
                rec = json.loads(ln)
                preds[model][cond][rec["id"]] = rec
    return preds


def eval_subset(manifest_sub: List[Dict[str, Any]], model_preds: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    ids = [m["id"] for m in manifest_sub]
    golds = [m["gold"] for m in manifest_sub]
    cond_stats = {}
    correct_vecs = {}

    for cond in CONDITIONS:
        if cond not in model_preds:
            continue
        cdict = model_preds[cond]
        present = [cid for cid in ids if cid in cdict]
        if len(present) < len(ids):
            continue
        c_vec = np.array([1 if cdict[cid]["correct"] else 0 for cid in ids], dtype=int)
        p_vec = [cdict[cid]["pred"] or "NONE" for cid in ids]
        parse_ok = float(np.mean([1 if cdict[cid]["parse_ok"] else 0 for cid in ids]))
        med_lat = float(np.median([cdict[cid]["latency_sec"] for cid in ids]))
        acc = float(c_vec.mean())
        ci_lo, ci_hi = bootstrap_acc_ci(c_vec)
        labels = sorted(set(golds))
        mf1 = float(f1_score(golds, p_vec, labels=labels, average="macro", zero_division=0))
        correct_vecs[cond] = c_vec
        cond_stats[cond] = {
            "n": len(ids),
            "correct": int(c_vec.sum()),
            "accuracy": round(acc, 4),
            "acc_pct": round(acc * 100.0, 2),
            "ci95_pct": [round(ci_lo * 100.0, 2), round(ci_hi * 100.0, 2)],
            "macro_f1": round(mf1, 4),
            "parse_rate": round(parse_ok, 4),
            "median_latency_sec": round(med_lat, 3),
        }

    # Paired tests
    pairs_out = {}
    raw_p = {}
    for h_name, ca, cb in PRIMARY_PAIRS:
        if ca in correct_vecs and cb in correct_vecs:
            res = paired_comparison(correct_vecs[ca], correct_vecs[cb])
            pairs_out[h_name] = res
            raw_p[h_name] = res["p_mcnemar"]
    adj_p = holm_bonferroni(raw_p)
    for k, v in adj_p.items():
        pairs_out[k]["p_holm"] = v

    return {"conditions": cond_stats, "paired_tests": pairs_out}


def main():
    manifest = [json.loads(ln) for ln in open(MANIFEST_PATH)]
    by_track = defaultdict(list)
    for m in manifest:
        by_track[m["track"]].append(m)

    preds = load_predictions()
    summary = {
        "models_evaluated": sorted(preds.keys()),
        "acoustic_probe": json.loads(ACOUSTIC_PROBE_PATH.read_text()) if ACOUSTIC_PROBE_PATH.exists() else {},
        "by_model": {},
        "stratified": {},
        "examples": {},
    }

    for model in sorted(preds.keys()):
        mp = preds[model]
        summary["by_model"][model] = {}
        for tr in ["ami_next", "mustard_intent", "expresso_stance"]:
            summary["by_model"][model][tr] = eval_subset(by_track[tr], mp)

        # Strict 5-10s subsets
        summary["by_model"][model]["mustard_intent_5to10s"] = eval_subset(
            [m for m in by_track["mustard_intent"] if m["in_5_to_10s"]], mp
        )
        summary["by_model"][model]["all_strict_5to10s"] = eval_subset(
            [m for m in manifest if m["in_5_to_10s"]], mp
        )
        summary["by_model"][model]["all_510"] = eval_subset(manifest, mp)

        # Stratified analyses: Pause-heavy vs Pause-light, and Text-Wrong vs Text-Right
        strat = {}
        for tr in ["ami_next", "mustard_intent", "expresso_stance"]:
            sub = by_track[tr]
            med_pr = float(np.median([m["acoustics"]["pause_ratio"] for m in sub]))
            high_p = [m for m in sub if m["acoustics"]["pause_ratio"] >= med_pr and m["acoustics"]["pause_seconds_removed"] >= 0.25]
            low_p = [m for m in sub if m["acoustics"]["pause_ratio"] < med_pr]
            strat[tr] = {
                "median_pause_ratio": round(med_pr, 4),
                "pause_heavy": eval_subset(high_p, mp) if len(high_p) >= 15 else {},
                "pause_light": eval_subset(low_p, mp) if len(low_p) >= 15 else {},
            }
            # Recovery on Text-Wrong (Lexically Incongruent) vs Preservation on Text-Right
            if "T0_punct" in mp and "A2_listen_first" in mp and "A1_multimodal" in mp:
                t_wrong = [m for m in sub if m["id"] in mp["T0_punct"] and not mp["T0_punct"][m["id"]]["correct"]]
                t_right = [m for m in sub if m["id"] in mp["T0_punct"] and mp["T0_punct"][m["id"]]["correct"]]
                strat[tr]["text_wrong_recovery"] = {
                    "n_text_wrong": len(t_wrong),
                    "A0_recovered": sum(1 for m in t_wrong if mp.get("A0_voice_pauses", {}).get(m["id"], {}).get("correct")),
                    "A1_recovered": sum(1 for m in t_wrong if mp["A1_multimodal"].get(m["id"], {}).get("correct")),
                    "A2_recovered": sum(1 for m in t_wrong if mp["A2_listen_first"].get(m["id"], {}).get("correct")),
                    "n_text_right": len(t_right),
                    "A0_broken": sum(1 for m in t_right if not mp.get("A0_voice_pauses", {}).get(m["id"], {}).get("correct")),
                    "A1_broken": sum(1 for m in t_right if not mp["A1_multimodal"].get(m["id"], {}).get("correct")),
                    "A2_broken": sum(1 for m in t_right if not mp["A2_listen_first"].get(m["id"], {}).get("correct")),
                }
        summary["stratified"][model] = strat

        # Pull concrete qualitative examples (audio wins over text, and text wins over audio)
        ex_list = []
        for tr in ["ami_next", "mustard_intent", "expresso_stance"]:
            if not all(c in mp for c in ["T0_punct", "A1_multimodal", "A2_listen_first", "A0_voice_pauses", "A_nopause"]):
                continue
            wins = []
            pause_wins = []
            for m in by_track[tr]:
                cid = m["id"]
                if cid not in mp["T0_punct"] or cid not in mp["A2_listen_first"]:
                    continue
                t_ok = mp["T0_punct"][cid]["correct"]
                a2_ok = mp["A2_listen_first"][cid]["correct"]
                a0_ok = mp["A0_voice_pauses"][cid]["correct"]
                anp_ok = mp["A_nopause"][cid]["correct"]
                if (not t_ok) and a2_ok:
                    wins.append({
                        "id": cid,
                        "track": tr,
                        "duration_sec": m["acoustics"]["duration_sec"],
                        "pause_ratio": m["acoustics"]["pause_ratio"],
                        "pause_sec_removed": m["acoustics"]["pause_seconds_removed"],
                        "transcript": m["transcript_raw"],
                        "gold": m["gold"],
                        "gold_label": m["gold_label"],
                        "t0_pred": mp["T0_punct"][cid]["pred"],
                        "a0_pred": mp["A0_voice_pauses"][cid]["pred"],
                        "a_nopause_pred": mp["A_nopause"][cid]["pred"],
                        "a2_raw": mp["A2_listen_first"][cid]["raw_output"],
                    })
                if a0_ok and (not anp_ok) and m["acoustics"]["pause_seconds_removed"] >= 0.5:
                    pause_wins.append({
                        "id": cid,
                        "track": tr,
                        "duration_sec": m["acoustics"]["duration_sec"],
                        "pause_sec_removed": m["acoustics"]["pause_seconds_removed"],
                        "transcript": m["transcript_raw"],
                        "gold": m["gold"],
                        "gold_label": m["gold_label"],
                        "a0_pred": mp["A0_voice_pauses"][cid]["pred"],
                        "a_nopause_pred": mp["A_nopause"][cid]["pred"],
                    })
            ex_list.extend(wins[:4])
            ex_list.extend(pause_wins[:2])
        summary["examples"][model] = ex_list

    with open(OUT_SUMMARY_PATH, "w") as f:
        json.dump(summary, f, indent=2)

    # Print concise human-readable summary table
    for model in summary["models_evaluated"]:
        print(f"\n==================== {model} ====================")
        for tr in ["ami_next", "mustard_intent", "mustard_intent_5to10s", "expresso_stance", "all_strict_5to10s"]:
            block = summary["by_model"][model].get(tr, {})
            conds = block.get("conditions", {})
            if not conds:
                continue
            print(f"\n  [{tr}]")
            for c in CONDITIONS:
                if c in conds:
                    cs = conds[c]
                    print(f"    {c:16s}: {cs['acc_pct']:5.1f}% [{cs['ci95_pct'][0]:4.1f}, {cs['ci95_pct'][1]:4.1f}] | F1={cs['macro_f1']:.3f} | parse={cs['parse_rate']*100:.0f}% | med={cs['median_latency_sec']:.2f}s")
            pt = block.get("paired_tests", {})
            for h_name, _, _ in PRIMARY_PAIRS:
                if h_name in pt:
                    r = pt[h_name]
                    sig = "***" if r["p_holm"] < 0.001 else ("**" if r["p_holm"] < 0.01 else ("*" if r["p_holm"] < 0.05 else "ns"))
                    print(f"    {h_name:24s}: {r['delta_pp']:+6.2f} pp [{r['ci95_pp'][0]:+5.1f}, {r['ci95_pp'][1]:+5.1f}] | wins {r['n10_a_wins']}:{r['n01_b_wins']} | p={r['p_mcnemar']:.4g} (holm={r['p_holm']:.4g} {sig})")


if __name__ == "__main__":
    main()
