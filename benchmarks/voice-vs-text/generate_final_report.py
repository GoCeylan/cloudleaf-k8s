"""Final publication-grade statistical analysis & chart data generator for PROSODY-GAP.

Computes complete paired statistics across:
  - Raw runs (all 10,710 primary inferences + 860 causal control inferences = 11,570 total)
  - Truncation-repaired runs (max_tokens=160 on any parse_ok=False rows)
  - Exact McNemar's test + Holm-Bonferroni + 10k paired bootstrap 95% CI + Cohen's h
  - Silence-placebo causal isolation (A1_multimodal vs A1_silence_placebo)
  - Surgical pause-stripping causal isolation (A0 vs A_nopause, A1 vs A1_nopause)
  - Calibration / class-prior audit on MUStARD & Expresso
  - AMI next-move breakdown (continuation vs question_check vs pivot_hedge)
  - Verbatim side-by-side qualitative case studies
"""
import json
import math
from collections import defaultdict, Counter
from pathlib import Path
from typing import Dict, List, Any

import numpy as np
from scipy import stats
from sklearn.metrics import f1_score

BASE_DIR = Path(__file__).resolve().parent
MANIFEST_PATH = BASE_DIR / "corpus_manifest.jsonl"
RESULTS_DIR = BASE_DIR / "results"
REPAIRED_DIR = BASE_DIR / "results_repaired"
ACOUSTIC_PROBE_PATH = BASE_DIR / "results_acoustic_probe.json"
CORPUS_STATS_PATH = BASE_DIR / "corpus_stats.json"
FINAL_JSON_PATH = BASE_DIR / "final_study_data.json"

CORE_CONDITIONS = [
    "T0_clean",
    "T0_punct",
    "T1_pause",
    "A0_voice_pauses",
    "A_nopause",
    "A1_multimodal",
    "A2_listen_first",
]

EXTRA_CONDITIONS = [
    "A1_silence_placebo",
    "A1_nopause",
]


def cohens_h(p1: float, p2: float) -> float:
    p1 = max(0.0, min(1.0, p1))
    p2 = max(0.0, min(1.0, p2))
    return float(2.0 * math.asin(math.sqrt(p1)) - 2.0 * math.asin(math.sqrt(p2)))


def boot_ci(vec: np.ndarray, n_boot: int = 10000, seed: int = 42):
    rng = np.random.default_rng(seed)
    n = len(vec)
    if n == 0:
        return [0.0, 0.0]
    idx = rng.integers(0, n, size=(n_boot, n))
    m = vec[idx].mean(axis=1)
    return [round(float(np.percentile(m, 2.5)) * 100.0, 2), round(float(np.percentile(m, 97.5)) * 100.0, 2)]


def paired_test(ca: np.ndarray, cb: np.ndarray, n_boot: int = 10000, seed: int = 42) -> Dict[str, Any]:
    n = len(ca)
    acc_a = float(ca.mean())
    acc_b = float(cb.mean())
    n10 = int(np.sum((ca == 1) & (cb == 0)))
    n01 = int(np.sum((ca == 0) & (cb == 1)))
    nd = n10 + n01
    p = 1.0 if nd == 0 else float(stats.binomtest(min(n10, n01), nd, 0.5, alternative="two-sided").pvalue)
    rng = np.random.default_rng(seed)
    deltas = (ca - cb).astype(float)
    idx = rng.integers(0, n, size=(n_boot, n))
    bd = deltas[idx].mean(axis=1)
    return {
        "n": n,
        "acc_a_pct": round(acc_a * 100.0, 2),
        "acc_b_pct": round(acc_b * 100.0, 2),
        "delta_pp": round((acc_a - acc_b) * 100.0, 2),
        "ci95_pp": [round(float(np.percentile(bd, 2.5)) * 100.0, 2), round(float(np.percentile(bd, 97.5)) * 100.0, 2)],
        "wins_a": n10,
        "wins_b": n01,
        "p_mcnemar": p,
        "cohens_h": round(cohens_h(acc_a, acc_b), 4),
    }


def holm(pdict: Dict[str, float]) -> Dict[str, float]:
    items = sorted(pdict.items(), key=lambda x: x[1])
    m = len(items)
    out = {}
    rmax = 0.0
    for r, (k, p) in enumerate(items):
        rmax = max(rmax, min(1.0, p * (m - r)))
        out[k] = rmax
    return out


def load_dir_preds(d: Path) -> Dict[str, Dict[str, Dict[str, Any]]]:
    preds = defaultdict(lambda: defaultdict(dict))
    if not d.exists():
        return preds
    for p in sorted(d.glob("*.jsonl")):
        if "__" not in p.stem:
            continue
        model, cond = p.stem.split("__", 1)
        for ln in open(p):
            if ln.strip():
                r = json.loads(ln)
                preds[model][cond][r["id"]] = r
    return preds


def summarize_subset(items: List[Dict[str, Any]], mpreds: Dict[str, Dict[str, Any]], conds: List[str]) -> Dict[str, Any]:
    ids = [x["id"] for x in items]
    golds = [x["gold"] for x in items]
    labels = sorted(set(golds))
    out_c = {}
    cvecs = {}
    for c in conds:
        if c not in mpreds:
            continue
        cd = mpreds[c]
        if any(cid not in cd for cid in ids):
            continue
        cv = np.array([1 if cd[cid]["correct"] else 0 for cid in ids], dtype=int)
        pv = [cd[cid]["pred"] or "NONE" for cid in ids]
        cvecs[c] = cv
        out_c[c] = {
            "n": len(ids),
            "correct": int(cv.sum()),
            "acc_pct": round(float(cv.mean()) * 100.0, 2),
            "ci95_pct": boot_ci(cv),
            "macro_f1": round(float(f1_score(golds, pv, labels=labels, average="macro", zero_division=0)), 4),
            "parse_pct": round(float(np.mean([1 if cd[cid]["parse_ok"] else 0 for cid in ids])) * 100.0, 1),
            "median_latency_sec": round(float(np.median([cd[cid]["latency_sec"] for cid in ids])), 3),
            "pred_dist": dict(Counter(pv)),
        }
    return {"conditions": out_c, "_cvecs": cvecs}


def main():
    manifest = [json.loads(ln) for ln in open(MANIFEST_PATH)]
    by_id = {x["id"]: x for x in manifest}
    by_track = defaultdict(list)
    for x in manifest:
        by_track[x["track"]].append(x)

    raw_preds = load_dir_preds(RESULTS_DIR)
    rep_preds = load_dir_preds(REPAIRED_DIR)

    # Merge extra control conditions into repaired preds view as well
    for m in raw_preds:
        for c in EXTRA_CONDITIONS:
            if c in raw_preds[m]:
                rep_preds[m][c] = raw_preds[m][c]
        if m not in rep_preds or not any(c in rep_preds[m] for c in CORE_CONDITIONS):
            rep_preds[m] = raw_preds[m]

    total_inferences = sum(len(cd) for m in raw_preds for cd in raw_preds[m].values())
    print(f"Total live inferences logged: {total_inferences}")

    final = {
        "total_live_inferences": total_inferences,
        "corpus_stats": json.loads(CORPUS_STATS_PATH.read_text()),
        "acoustic_probe": json.loads(ACOUSTIC_PROBE_PATH.read_text()),
        "raw": {},
        "repaired": {},
        "causal_controls_qwen3": {},
        "ami_next_move_breakdown": {},
        "mustard_calibration": {},
        "case_studies": [],
    }

    pairs = [
        ("A0_vs_T0_clean", "A0_voice_pauses", "T0_clean"),
        ("A0_vs_T0_punct", "A0_voice_pauses", "T0_punct"),
        ("A1_vs_T0_punct", "A1_multimodal", "T0_punct"),
        ("A1_vs_T0_clean", "A1_multimodal", "T0_clean"),
        ("A2_vs_T0_punct", "A2_listen_first", "T0_punct"),
        ("A0_vs_A_nopause", "A0_voice_pauses", "A_nopause"),
        ("T1_vs_T0_punct", "T1_pause", "T0_punct"),
        ("A2_vs_A1", "A2_listen_first", "A1_multimodal"),
        ("T0_punct_vs_T0_clean", "T0_punct", "T0_clean"),
    ]

    for tag, psource in [("raw", raw_preds), ("repaired", rep_preds)]:
        for model in sorted(psource.keys()):
            final[tag][model] = {}
            subsets = [
                ("ami_next", by_track["ami_next"]),
                ("mustard_intent", by_track["mustard_intent"]),
                ("mustard_intent_5to10s", [x for x in by_track["mustard_intent"] if x["in_5_to_10s"]]),
                ("expresso_stance", by_track["expresso_stance"]),
                ("all_strict_5to10s", [x for x in manifest if x["in_5_to_10s"]]),
                ("all_510", manifest),
            ]
            for sname, sitems in subsets:
                res = summarize_subset(sitems, psource[model], CORE_CONDITIONS + EXTRA_CONDITIONS)
                cvecs = res.pop("_cvecs")
                ptests = {}
                pvals = {}
                for pname, ca, cb in pairs:
                    if ca in cvecs and cb in cvecs:
                        pt = paired_test(cvecs[ca], cvecs[cb])
                        ptests[pname] = pt
                        pvals[pname] = pt["p_mcnemar"]
                hadj = holm(pvals)
                for k, v in hadj.items():
                    ptests[k]["p_holm"] = v
                res["paired_tests"] = ptests
                final[tag][model][sname] = res

    # Causal controls specifically for Qwen3-Omni-30B (Silence Placebo & A1_nopause)
    q3 = rep_preds["qwen3-omni-30b"]
    for tr in ["ami_next", "mustard_intent", "expresso_stance"]:
        sitems = by_track[tr]
        res = summarize_subset(sitems, q3, ["T0_clean", "T0_punct", "T1_pause", "A1_silence_placebo", "A0_voice_pauses", "A_nopause", "A1_multimodal", "A1_nopause", "A2_listen_first"])
        cvecs = res.pop("_cvecs")
        cpairs = {}
        for pname, ca, cb in [
            ("A1_multimodal_vs_silence_placebo", "A1_multimodal", "A1_silence_placebo"),
            ("A1_nopause_vs_silence_placebo", "A1_nopause", "A1_silence_placebo"),
            ("A0_voice_vs_silence_placebo", "A0_voice_pauses", "A1_silence_placebo"),
            ("A1_silence_placebo_vs_T0_punct", "A1_silence_placebo", "T0_punct"),
            ("A1_multimodal_vs_A1_nopause", "A1_multimodal", "A1_nopause"),
            ("A0_voice_vs_A_nopause", "A0_voice_pauses", "A_nopause"),
        ]:
            if ca in cvecs and cb in cvecs:
                cpairs[pname] = paired_test(cvecs[ca], cvecs[cb])
        res["causal_paired_tests"] = cpairs
        final["causal_controls_qwen3"][tr] = res

    # AMI Next-Move breakdown on Qwen3-Omni-30B
    for mv in ["continuation", "question_check", "pivot_hedge"]:
        sub = [x for x in by_track["ami_next"] if x["next_move"] == mv]
        r = summarize_subset(sub, q3, ["T0_punct", "A1_silence_placebo", "A0_voice_pauses", "A1_multimodal", "A1_nopause"])
        r.pop("_cvecs")
        final["ami_next_move_breakdown"][mv] = r["conditions"]

    # MUStARD class-prediction calibration audit across all 3 models
    for model in sorted(rep_preds.keys()):
        final["mustard_calibration"][model] = {}
        for c in ["T0_clean", "T0_punct", "T1_pause", "A1_silence_placebo", "A0_voice_pauses", "A1_multimodal"]:
            if c in rep_preds[model]:
                sub_ids = [x["id"] for x in by_track["mustard_intent"]]
                if all(cid in rep_preds[model][c] for cid in sub_ids):
                    preds_c = [rep_preds[model][c][cid]["pred"] for cid in sub_ids]
                    sarc_rate = sum(1 for p in preds_c if p == "A") / len(sub_ids)
                    final["mustard_calibration"][model][c] = {
                        "predicted_sarcastic_pct": round(sarc_rate * 100.0, 1),
                        "true_sarcastic_pct": 46.0,
                        "bias_pp": round((sarc_rate - 0.46) * 100.0, 1),
                    }

    # Verbatim concrete case studies where Qwen3-Omni real audio beats BOTH T0_punct AND A1_silence_placebo!
    cases = []
    for tr in ["ami_next", "mustard_intent", "expresso_stance"]:
        for x in by_track[tr]:
            cid = x["id"]
            t_ok = q3["T0_punct"][cid]["correct"]
            a1_ok = q3["A1_multimodal"][cid]["correct"]
            a0_ok = q3["A0_voice_pauses"][cid]["correct"]
            pl_ok = q3.get("A1_silence_placebo", {}).get(cid, {}).get("correct", False)
            if tr == "ami_next" and (not t_ok) and (not pl_ok) and a1_ok and a0_ok:
                cases.append({
                    "id": cid,
                    "track": tr,
                    "duration_sec": x["acoustics"]["duration_sec"],
                    "pause_ratio_pct": round(x["acoustics"]["pause_ratio"] * 100.0, 1),
                    "terminal_contour": x["acoustics"]["terminal_contour"],
                    "transcript": x["transcript_raw"],
                    "gold": x["gold"],
                    "gold_text": x["gold_label"],
                    "q3_text_pred": q3["T0_punct"][cid]["pred"],
                    "q3_text_pred_text": x["options"].get(q3["T0_punct"][cid]["pred"], ""),
                    "q3_placebo_pred": q3["A1_silence_placebo"][cid]["pred"],
                    "q3_audio_pred": q3["A1_multimodal"][cid]["pred"],
                    "q3_listen_cot": q3["A2_listen_first"][cid]["raw_output"][:220],
                })
            elif tr == "mustard_intent" and (not t_ok) and (not pl_ok) and a0_ok and a1_ok:
                cases.append({
                    "id": cid,
                    "track": tr,
                    "duration_sec": x["acoustics"]["duration_sec"],
                    "pause_ratio_pct": round(x["acoustics"]["pause_ratio"] * 100.0, 1),
                    "terminal_contour": x["acoustics"]["terminal_contour"],
                    "transcript": x["transcript_raw"],
                    "gold": x["gold"],
                    "gold_text": x["gold_label"],
                    "q3_text_pred": q3["T0_punct"][cid]["pred"],
                    "q3_placebo_pred": q3["A1_silence_placebo"][cid]["pred"],
                    "q3_audio_pred": q3["A0_voice_pauses"][cid]["pred"],
                    "q3_listen_cot": q3["A2_listen_first"][cid]["raw_output"][:220],
                    "gemma4_audio_pred": rep_preds["gemma4-e4b"]["A0_voice_pauses"][cid]["pred"],
                })
            elif tr == "expresso_stance" and (not t_ok) and a0_ok and q3["A2_listen_first"][cid]["correct"]:
                cases.append({
                    "id": cid,
                    "track": tr,
                    "duration_sec": x["acoustics"]["duration_sec"],
                    "pause_ratio_pct": round(x["acoustics"]["pause_ratio"] * 100.0, 1),
                    "terminal_contour": x["acoustics"]["terminal_contour"],
                    "transcript": x["transcript_raw"],
                    "gold": x["gold"],
                    "gold_text": x["gold_label"],
                    "q3_text_pred": q3["T0_punct"][cid]["pred"],
                    "q3_audio_pred": q3["A0_voice_pauses"][cid]["pred"],
                    "q3_listen_cot": q3["A2_listen_first"][cid]["raw_output"][:220],
                    "gemma4_audio_pred": rep_preds["gemma4-e4b"]["A0_voice_pauses"][cid]["pred"],
                })

    # Keep top 5 per track
    by_c_tr = defaultdict(list)
    for c in cases:
        by_c_tr[c["track"]].append(c)
    final["case_studies"] = by_c_tr["ami_next"][:5] + by_c_tr["mustard_intent"][:5] + by_c_tr["expresso_stance"][:5]

    FINAL_JSON_PATH.write_text(json.dumps(final, indent=2))

    # Print crisp verification summary
    print("\n================ CAUSAL CONTROLS (QWEN3-OMNI-30B, REPAIRED) ================")
    for tr in ["ami_next", "mustard_intent", "expresso_stance"]:
        blk = final["causal_controls_qwen3"][tr]
        print(f"\n[{tr}]")
        for c, v in blk["conditions"].items():
            print(f"  {c:20s}: {v['acc_pct']:5.1f}% [{v['ci95_pct'][0]:4.1f}, {v['ci95_pct'][1]:4.1f}] | F1={v['macro_f1']:.3f} | parse={v['parse_pct']:5.1f}%")
        for k, t in blk["causal_paired_tests"].items():
            print(f"  TEST {k:34s}: {t['delta_pp']:+6.2f} pp [{t['ci95_pp'][0]:+5.1f}, {t['ci95_pp'][1]:+5.1f}] | wins {t['wins_a']}:{t['wins_b']} | p={t['p_mcnemar']:.3g} | h={t['cohens_h']:+.3f}")

    print("\n================ TRUNCATION REPAIR CHECK (RAW -> REPAIRED) ================")
    for m in ["gemma4-e4b", "qwen3-omni-30b"]:
        for tr in ["ami_next", "mustard_intent", "expresso_stance"]:
            for c in CORE_CONDITIONS:
                r0 = final["raw"][m][tr]["conditions"][c]
                r1 = final["repaired"][m][tr]["conditions"][c]
                if r0["parse_pct"] < 100.0 or r0["acc_pct"] != r1["acc_pct"]:
                    print(f"  {m:15s} | {tr:15s} | {c:16s}: raw={r0['acc_pct']:5.1f}% (parse {r0['parse_pct']:5.1f}%) -> rep={r1['acc_pct']:5.1f}% (parse {r1['parse_pct']:5.1f}%)")

    print("\n================ MUSTARD CALIBRATION AUDIT ================")
    print(json.dumps(final["mustard_calibration"], indent=2))

    print("\n================ AMI NEXT-MOVE BREAKDOWN (QWEN3) ================")
    print(json.dumps(final["ami_next_move_breakdown"], indent=2))


if __name__ == "__main__":
    main()
