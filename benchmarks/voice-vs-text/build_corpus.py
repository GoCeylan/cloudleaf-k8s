"""Build the 3-track real-human 5-10s speech benchmark corpus (PROSODY-GAP).

Tracks:
  1. ami_next (N=150, strictly 5.0-10.0s): Unscripted real human workplace meetings
     (edinburghcstr/ami ihm test). Predict the speaker's actual next unspoken sentence
     from 4 same-meeting hard topical options.
  2. mustard_intent (N=200, incl. 69 strictly 5-10s): Real spoken dialogue sarcasm vs
     sincere pragmatic intent (DynamicSuperb/SarcasmDetection_Mustard).
  3. expresso_stance (N=160, strictly 5.0-10.0s): Lexically neutral real 48kHz speech
     across 4 balanced pragmatic intents (confused, enthusiastic, reluctant, matter-of-fact).

For every clip, saves:
  - 16kHz mono full WAV (voice + natural pauses)
  - 16kHz mono surgically pause-stripped WAV (voice WITHOUT pauses >150ms)
  - 18 deterministic acoustic & pause features + prosody annotation string
  - Deterministic SHA256SUMS manifest
"""
import hashlib
import io
import json
import os
import random
import re
from collections import defaultdict, Counter
from pathlib import Path
from typing import List, Dict, Any

import numpy as np
import soundfile as sf
from datasets import load_dataset, Audio
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from acoustic_utils import (
    TARGET_SR,
    strip_punctuation,
    load_mono_16k,
    extract_acoustic_features,
    strip_pauses_audio,
)

BASE_DIR = Path(__file__).resolve().parent
AUDIO_DIR = BASE_DIR / "audio_cache"
MANIFEST_PATH = BASE_DIR / "corpus_manifest.jsonl"
STATS_PATH = BASE_DIR / "corpus_stats.json"
SHA_PATH = BASE_DIR / "SHA256SUMS"
SEED = 20261203


def jaccard_words(a: str, b: str) -> float:
    sa = set(strip_punctuation(a).split())
    sb = set(strip_punctuation(b).split())
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / len(sa | sb)


def clean_ami_text(t: str) -> str:
    """Convert AMI uppercase ASR-style text into clean readable sentence case."""
    t = re.sub(r"\s+", " ", t.strip())
    if not t:
        return ""
    s = t.lower()
    s = re.sub(r"\bi\b", "I", s)
    s = re.sub(r"\bi'm\b", "I'm", s)
    s = re.sub(r"\bi've\b", "I've", s)
    s = re.sub(r"\bi'll\b", "I'll", s)
    s = re.sub(r"\bi'd\b", "I'd", s)
    return s[0].upper() + s[1:]


def classify_next_move(next_text: str) -> str:
    """Deterministic discourse-move label on the ground-truth next sentence."""
    low = strip_punctuation(next_text)
    toks = low.split()
    first3 = set(toks[:3])
    if any(w in first3 for w in ["but", "however", "actually", "wait", "no", "well", "though", "nah", "except"]):
        return "pivot_hedge"
    if any(w in first3 for w in ["what", "why", "how", "when", "where", "who", "do", "does", "did", "can", "could", "would", "is", "are", "should"]) or "?" in next_text:
        return "question_check"
    return "continuation"


def save_clip_pair(clip_id: str, y: np.ndarray, sr: int, transcript: str) -> Dict[str, Any]:
    """Save full + pause-stripped 16kHz WAVs and extract acoustic features."""
    full_path = AUDIO_DIR / f"{clip_id}_full.wav"
    nopause_path = AUDIO_DIR / f"{clip_id}_nopause.wav"
    sf.write(str(full_path), y, sr, subtype="PCM_16")
    y_np, removed_sec = strip_pauses_audio(y, sr, keep_gap_ms=20)
    sf.write(str(nopause_path), y_np, sr, subtype="PCM_16")
    feats = extract_acoustic_features(y, sr, transcript)
    feats["nopause_duration_sec"] = round(float(len(y_np) / sr), 3)
    feats["pause_seconds_removed"] = removed_sec
    return {
        "wav_full": str(full_path.relative_to(BASE_DIR)),
        "wav_nopause": str(nopause_path.relative_to(BASE_DIR)),
        "acoustics": feats,
    }


def build_mustard(rng: random.Random) -> List[Dict[str, Any]]:
    print("\n[Track 2] Building MUStARD-Intent (N=200 real spoken clips)...")
    ds = load_dataset("DynamicSuperb/SarcasmDetection_Mustard", split="test")
    ds = ds.cast_column("audio", Audio(decode=False))
    items = []
    for idx, row in enumerate(ds):
        clip_id = f"mustard_{idx:03d}"
        y, sr = load_mono_16k(io.BytesIO(row["audio"]["bytes"]))
        raw_text = row["utterance"].strip()
        clean_text = strip_punctuation(raw_text)
        info = save_clip_pair(clip_id, y, sr, raw_text)
        dur = info["acoustics"]["duration_sec"]
        is_sarcastic = bool(row["label"])
        gold = "A" if is_sarcastic else "B"
        items.append({
            "id": clip_id,
            "track": "mustard_intent",
            "source_dataset": "DynamicSuperb/SarcasmDetection_Mustard",
            "source_id": row["file"],
            "show": row["show"],
            "transcript_raw": raw_text,
            "transcript_clean": clean_text,
            "in_5_to_10s": bool(5.0 <= dur <= 10.0),
            "in_3_to_10s": bool(3.0 <= dur <= 10.0),
            "options": {
                "A": "SARCASTIC (ironic, mocking, or intending the opposite of the literal words)",
                "B": "SINCERE (literal, genuine, straightforward intent)",
            },
            "gold": gold,
            "gold_label": "SARCASTIC" if is_sarcastic else "SINCERE",
            **info,
        })
    print(f"  Built {len(items)} MUStARD clips (5-10s subset: {sum(x['in_5_to_10s'] for x in items)})")
    return items


def build_expresso(rng: random.Random, per_class: int = 40) -> List[Dict[str, Any]]:
    print(f"\n[Track 3] Building Expresso-Stance5to10 (N={per_class*4}, strictly 5.0-10.0s)...")
    target_styles = {
        "confused": ("A", "CONFUSED (uncertain, puzzled, or questioning intent)"),
        "happy": ("B", "ENTHUSIASTIC (upbeat, eager, warm, or approving intent)"),
        "sad": ("C", "RELUCTANT (dejected, discouraged, sorrowful, or hesitant intent)"),
        "default": ("D", "MATTER-OF-FACT (calm, neutral, plain literal delivery)"),
    }
    options_map = {code: desc for code, desc in target_styles.values()}
    buckets = defaultdict(list)

    ds = load_dataset("ylacombe/expresso", "read", split="train", streaming=True)
    ds = ds.cast_column("audio", Audio(decode=False))
    for i, row in enumerate(ds):
        st = row["style"]
        if st not in target_styles:
            continue
        if len(buckets[st]) >= per_class * 3:
            if all(len(buckets[k]) >= per_class * 2 for k in target_styles):
                break
            continue
        b = row["audio"]["bytes"]
        dur = sf.info(io.BytesIO(b)).duration
        if 5.0 <= dur <= 10.0 and len(row["text"].split()) >= 8:
            buckets[st].append({
                "source_id": row["id"],
                "speaker_id": row["speaker_id"],
                "style": st,
                "text": row["text"].strip(),
                "bytes": b,
                "dur": dur,
            })
        if i >= 11500:
            break

    items = []
    idx_global = 0
    for st in ["confused", "happy", "sad", "default"]:
        pool = buckets[st]
        rng.shuffle(pool)
        selected = pool[:per_class]
        print(f"  style={st:10s}: pool={len(pool):3d}, selected={len(selected)}")
        gold_code, _ = target_styles[st]
        for rec in selected:
            clip_id = f"expresso_{idx_global:03d}"
            idx_global += 1
            y, sr = load_mono_16k(io.BytesIO(rec["bytes"]))
            raw_text = rec["text"]
            clean_text = strip_punctuation(raw_text)
            info = save_clip_pair(clip_id, y, sr, raw_text)
            items.append({
                "id": clip_id,
                "track": "expresso_stance",
                "source_dataset": "ylacombe/expresso",
                "source_id": rec["source_id"],
                "speaker_id": rec["speaker_id"],
                "transcript_raw": raw_text,
                "transcript_clean": clean_text,
                "in_5_to_10s": True,
                "in_3_to_10s": True,
                "options": options_map,
                "gold": gold_code,
                "gold_label": st.upper(),
                **info,
            })
    rng.shuffle(items)
    print(f"  Built {len(items)} Expresso 5-10s clips")
    return items


def build_ami_next(rng: random.Random, target_n: int = 150) -> List[Dict[str, Any]]:
    print(f"\n[Track 1] Building AMI-Next5to10 (target N={target_n}, strictly 5.0-10.0s, unscripted meetings)...")
    ds = load_dataset("edinburghcstr/ami", "ihm", split="test", streaming=True)
    ds = ds.cast_column("audio", Audio(decode=False))

    meetings = defaultdict(list)
    # Stream entire test split (~12,643 rows) or stop once we have 8 complete meetings
    seen_meetings_order = []
    for i, row in enumerate(ds):
        mid = row["meeting_id"]
        if mid not in meetings:
            seen_meetings_order.append(mid)
            if len(seen_meetings_order) > 10:
                break
        meetings[mid].append({
            "meeting_id": mid,
            "audio_id": row["audio_id"],
            "speaker_id": row["speaker_id"],
            "begin_time": float(row["begin_time"]),
            "end_time": float(row["end_time"]),
            "dur": float(row["end_time"]) - float(row["begin_time"]),
            "text": row["text"].strip(),
            "bytes": row["audio"]["bytes"],
        })

    print(f"  Loaded {len(meetings)} AMI test meetings ({sum(len(v) for v in meetings.values())} utterances)")

    candidates = []
    for mid, utts in meetings.items():
        utts.sort(key=lambda r: (r["begin_time"], r["end_time"]))
        # Build TF-IDF over substantive utterances in this meeting for hard topical distractors
        substantive_indices = [
            j for j, u in enumerate(utts)
            if len(strip_punctuation(u["text"]).split()) >= 7
        ]
        if len(substantive_indices) < 25:
            continue
        sub_texts = [clean_ami_text(utts[j]["text"]) for j in substantive_indices]
        vec = TfidfVectorizer(stop_words="english", max_features=3000)
        tfidf = vec.fit_transform(sub_texts)
        idx_to_subpos = {j: pos for pos, j in enumerate(substantive_indices)}

        # Find genuine 5.0-10.0s single utterances (or 2-segment same-speaker spans with <=1.2s real pause)
        # followed immediately by the SAME speaker's next substantive sentence!
        used_indices = set()
        for j in range(len(utts) - 1):
            if j in used_indices:
                continue
            u = utts[j]
            words_u = strip_punctuation(u["text"]).split()
            span_indices = [j]
            clip_start = u["begin_time"]
            clip_end = u["end_time"]
            clip_text_parts = [u["text"]]

            # If single utterance is 2.2-5.0s, check if next same-speaker utterance within 1.5s forms a 5.0-10.0s natural clip
            if 2.2 <= u["dur"] < 5.0 and j + 1 < len(utts):
                # Look for next utterance by same speaker before another speaker interrupts with >=5 words
                nxt = utts[j + 1]
                gap = nxt["begin_time"] - u["end_time"]
                combined_dur = nxt["end_time"] - u["begin_time"]
                if nxt["speaker_id"] == u["speaker_id"] and 0.0 <= gap <= 1.5 and 5.0 <= combined_dur <= 10.0:
                    span_indices.append(j + 1)
                    clip_end = nxt["end_time"]
                    clip_text_parts.append(nxt["text"])

            clip_dur = clip_end - clip_start
            full_clip_text = " ".join(clip_text_parts)
            if not (5.0 <= clip_dur <= 10.0) or len(strip_punctuation(full_clip_text).split()) < 11:
                continue

            # Find immediate next unspoken sentence by the SAME speaker (within 3.5s, allowing short backchannels <=3 words from others)
            last_idx = span_indices[-1]
            next_idx = None
            same_speaker = False
            for k in range(last_idx + 1, min(len(utts), last_idx + 5)):
                cand = utts[k]
                gap_after = cand["begin_time"] - clip_end
                if gap_after < -0.5 or gap_after > 3.5:
                    break
                cand_words = strip_punctuation(cand["text"]).split()
                if cand["speaker_id"] == u["speaker_id"] and len(cand_words) >= 7:
                    next_idx = k
                    same_speaker = True
                    break
                if len(cand_words) >= 5 and cand["speaker_id"] != u["speaker_id"]:
                    # Another speaker took the floor substantively — stop searching for same-speaker
                    break

            if next_idx is None:
                continue

            true_next_raw = clean_ami_text(utts[next_idx]["text"])
            true_words = len(strip_punctuation(true_next_raw).split())
            if true_words < 7 or true_words > 45:
                continue

            # Retrieve 3 hard same-meeting topical distractors (>=20 turns away, similar length, high TF-IDF similarity to clip!)
            clip_vec = vec.transform([clean_ami_text(full_clip_text)])
            sims = cosine_similarity(clip_vec, tfidf)[0]
            ranked = np.argsort(-sims)

            distractors = []
            for pos in ranked:
                orig_j = substantive_indices[int(pos)]
                if abs(orig_j - last_idx) < 20 or abs(orig_j - next_idx) < 20:
                    continue
                d_text = clean_ami_text(utts[orig_j]["text"])
                d_words = len(strip_punctuation(d_text).split())
                if not (max(7, int(0.55 * true_words)) <= d_words <= int(1.65 * true_words) + 3):
                    continue
                if jaccard_words(d_text, true_next_raw) > 0.40:
                    continue
                if jaccard_words(d_text, full_clip_text) > 0.55:
                    continue
                if any(jaccard_words(d_text, prev_d) > 0.40 for prev_d in distractors):
                    continue
                distractors.append(d_text)
                if len(distractors) == 3:
                    break

            if len(distractors) < 3:
                continue

            # Mark span + next as used so no clip overlaps another clip's ground truth!
            for ui in span_indices + [next_idx]:
                used_indices.add(ui)

            candidates.append({
                "meeting_id": mid,
                "speaker_id": u["speaker_id"],
                "audio_id": "+".join(utts[si]["audio_id"] for si in span_indices),
                "span_utts": [utts[si] for si in span_indices],
                "clip_text": clean_ami_text(full_clip_text),
                "true_next": true_next_raw,
                "distractors": distractors,
                "same_speaker_next": same_speaker,
                "gap_to_next_sec": round(utts[next_idx]["begin_time"] - clip_end, 3),
                "n_segments": len(span_indices),
            })

    print(f"  Found {len(candidates)} non-overlapping real AMI 5-10s same-speaker next-sentence candidates")
    rng.shuffle(candidates)
    selected = candidates[:target_n]

    # Balance A/B/C/D gold letter assignments deterministically
    letters = ["A", "B", "C", "D"]
    items = []
    for idx, c in enumerate(selected):
        clip_id = f"ami_{idx:03d}"
        # Reconstruct exact continuous 16kHz audio preserving true inter-segment silence gap
        segs = []
        for s_i, su in enumerate(c["span_utts"]):
            y_seg, sr = load_mono_16k(io.BytesIO(su["bytes"]))
            if s_i > 0:
                gap_s = max(0.0, su["begin_time"] - c["span_utts"][s_i - 1]["end_time"])
                gap_samples = int(gap_s * TARGET_SR)
                if gap_samples > 0:
                    # Low-level natural room floor matching segment edge RMS (avoid digital zero artifact)
                    noise_floor = min(0.0005, float(np.percentile(np.abs(y_seg), 5)) * 0.5)
                    pad = rng.gauss(0, 1) * 0.0 + np.random.default_rng(SEED + idx + s_i).normal(0, noise_floor, gap_samples).astype(np.float32)
                    segs.append(pad)
            segs.append(y_seg)
        y_full = np.concatenate(segs)
        dur_actual = len(y_full) / TARGET_SR
        # Guardrail: clamp to exact [5.0, 10.0]s if minor rounding exists
        if dur_actual > 10.05:
            y_full = y_full[: int(10.0 * TARGET_SR)]
        info = save_clip_pair(clip_id, y_full, TARGET_SR, c["clip_text"])

        # Deterministic balanced gold letter
        gold_letter = letters[idx % 4]
        other_letters = [l for l in letters if l != gold_letter]
        d_order = list(c["distractors"])
        rng.shuffle(d_order)
        options = {gold_letter: c["true_next"]}
        for ol, dt in zip(other_letters, d_order):
            options[ol] = dt
        options = {k: options[k] for k in letters}

        items.append({
            "id": clip_id,
            "track": "ami_next",
            "source_dataset": "edinburghcstr/ami",
            "meeting_id": c["meeting_id"],
            "speaker_id": c["speaker_id"],
            "source_id": c["audio_id"],
            "n_segments": c["n_segments"],
            "same_speaker_next": c["same_speaker_next"],
            "gap_to_next_sec": c["gap_to_next_sec"],
            "transcript_raw": c["clip_text"],
            "transcript_clean": strip_punctuation(c["clip_text"]),
            "in_5_to_10s": bool(4.95 <= info["acoustics"]["duration_sec"] <= 10.05),
            "in_3_to_10s": True,
            "options": options,
            "gold": gold_letter,
            "gold_label": c["true_next"],
            "next_move": classify_next_move(c["true_next"]),
            **info,
        })

    print(f"  Built {len(items)} AMI-Next5to10 clips | gold dist={dict(Counter(x['gold'] for x in items))} | moves={dict(Counter(x['next_move'] for x in items))}")
    return items


def main():
    AUDIO_DIR.mkdir(parents=True, exist_ok=True)
    rng = random.Random(SEED)

    ami_items = build_ami_next(rng, target_n=150)
    mustard_items = build_mustard(rng)
    expresso_items = build_expresso(rng, per_class=40)

    all_items = ami_items + mustard_items + expresso_items
    with open(MANIFEST_PATH, "w") as f:
        for it in all_items:
            f.write(json.dumps(it, ensure_ascii=False) + "\n")

    # Compute summary stats & SHA256
    stats = {
        "total_clips": len(all_items),
        "strict_5_to_10s_clips": sum(1 for x in all_items if x["in_5_to_10s"]),
        "tracks": {},
    }
    for tr in ["ami_next", "mustard_intent", "expresso_stance"]:
        sub = [x for x in all_items if x["track"] == tr]
        durs = [x["acoustics"]["duration_sec"] for x in sub]
        pr = [x["acoustics"]["pause_ratio"] for x in sub]
        rem = [x["acoustics"]["pause_seconds_removed"] for x in sub]
        stats["tracks"][tr] = {
            "n": len(sub),
            "n_5_to_10s": sum(1 for x in sub if x["in_5_to_10s"]),
            "dur_min": round(min(durs), 2),
            "dur_med": round(float(np.median(durs)), 2),
            "dur_max": round(max(durs), 2),
            "mean_pause_ratio": round(float(np.mean(pr)), 4),
            "mean_pause_sec_removed": round(float(np.mean(rem)), 3),
            "gold_distribution": dict(Counter(x["gold"] for x in sub)),
        }

    with open(STATS_PATH, "w") as f:
        json.dump(stats, f, indent=2)

    # SHA256SUMS of manifest + stats
    lines = []
    for p in [MANIFEST_PATH, STATS_PATH]:
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        lines.append(f"{h}  {p.name}")
    SHA_PATH.write_text("\n".join(lines) + "\n")

    print("\n=== CORPUS BUILD COMPLETE ===")
    print(json.dumps(stats, indent=2))


if __name__ == "__main__":
    main()
