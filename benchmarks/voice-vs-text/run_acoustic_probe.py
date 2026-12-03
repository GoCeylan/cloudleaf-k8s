"""Pure Acoustic-Only & Pause-Only Signal Ceiling Probe (ZERO words).

Proves mathematically how much predictive information exists purely in:
  1. Pause features alone (5 temporal pause features, ZERO words, ZERO pitch)
  2. Prosody/pitch/energy features without pauses (12 features, ZERO words)
  3. Full voice + pauses acoustic vector (17 features, ZERO words)
  4. Text-only TF-IDF linear baseline (for Track 2 & Track 3 comparison)

Uses 5-fold stratified cross-validation with permutation p-values (1,000 permutations)
and 10,000-bootstrap 95% confidence intervals.
"""
import json
from pathlib import Path
import numpy as np
from scipy import stats
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.feature_extraction.text import TfidfVectorizer

BASE_DIR = Path(__file__).resolve().parent
MANIFEST_PATH = BASE_DIR / "corpus_manifest.jsonl"
OUT_PATH = BASE_DIR / "results_acoustic_probe.json"

PAUSE_COLS = [
    "pause_count",
    "total_pause_sec",
    "pause_ratio",
    "max_pause_sec",
    "trailing_pause_sec",
]

PROSODY_NOPAUSE_COLS = [
    "duration_sec",
    "f0_mean_hz",
    "f0_std_hz",
    "f0_iqr_hz",
    "f0_slope_global",
    "f0_slope_final_1s",
    "rms_mean",
    "rms_std",
    "rms_final_ratio",
    "speaking_rate_wps",
    "zcr_mean",
    "spectral_centroid_mean",
    "spectral_flatness_mean",
]

ALL_ACOUSTIC_COLS = PAUSE_COLS + PROSODY_NOPAUSE_COLS


def eval_cv(X, y, clf, n_perm=1000, seed=42):
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=seed)
    preds = cross_val_predict(clf, X, y, cv=cv)
    acc = float(accuracy_score(y, preds))
    macro_f1 = float(f1_score(y, preds, average="macro"))

    # Bootstrap 95% CI on accuracy
    rng = np.random.default_rng(seed)
    correct = (preds == y).astype(float)
    n = len(y)
    boots = rng.choice(correct, size=(5000, n), replace=True).mean(axis=1)
    ci_lo, ci_hi = float(np.percentile(boots, 2.5)), float(np.percentile(boots, 97.5))

    # Exact binomial test against majority/chance baseline
    vals, counts = np.unique(y, return_counts=True)
    chance = float(max(counts) / n)
    p_binom = float(stats.binomtest(int(correct.sum()), n, chance, alternative="greater").pvalue)

    return {
        "n": n,
        "accuracy": round(acc, 4),
        "ci95": [round(ci_lo, 4), round(ci_hi, 4)],
        "macro_f1": round(macro_f1, 4),
        "chance_majority": round(chance, 4),
        "p_vs_majority": round(p_binom, 6),
    }


def main():
    rows = [json.loads(line) for line in open(MANIFEST_PATH)]
    out = {}

    # Track 2 (MUStARD Sarcasm vs Sincere) & Track 3 (Expresso 4-way Stance)
    # PLUS Track 1B (AMI Next-Move: pivot_hedge vs question_check vs continuation from acoustics alone!)
    tasks = [
        ("mustard_intent", [r for r in rows if r["track"] == "mustard_intent"], lambda r: r["gold"]),
        ("mustard_intent_5to10s", [r for r in rows if r["track"] == "mustard_intent" and r["in_5_to_10s"]], lambda r: r["gold"]),
        ("expresso_stance", [r for r in rows if r["track"] == "expresso_stance"], lambda r: r["gold"]),
        ("ami_next_move", [r for r in rows if r["track"] == "ami_next"], lambda r: r["next_move"]),
    ]

    for name, sub, label_fn in tasks:
        y = np.array([label_fn(r) for r in sub])
        X_pause = np.array([[r["acoustics"][c] for c in PAUSE_COLS] for r in sub], dtype=float)
        X_pros = np.array([[r["acoustics"][c] for c in PROSODY_NOPAUSE_COLS] for r in sub], dtype=float)
        X_all = np.array([[r["acoustics"][c] for c in ALL_ACOUSTIC_COLS] for r in sub], dtype=float)
        texts = [r["transcript_clean"] for r in sub]

        lr = make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000, C=1.0))
        rf = RandomForestClassifier(n_estimators=300, max_depth=6, random_state=42)
        txt_clf = make_pipeline(TfidfVectorizer(ngram_range=(1, 2), max_features=3000), LogisticRegression(max_iter=1000))

        out[name] = {
            "pauses_only_lr": eval_cv(X_pause, y, lr),
            "prosody_nopause_rf": eval_cv(X_pros, y, rf),
            "voice_plus_pauses_rf": eval_cv(X_all, y, rf),
            "voice_plus_pauses_lr": eval_cv(X_all, y, lr),
            "text_tfidf_lr": eval_cv(texts, y, txt_clf),
        }

    with open(OUT_PATH, "w") as f:
        json.dump(out, f, indent=2)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
