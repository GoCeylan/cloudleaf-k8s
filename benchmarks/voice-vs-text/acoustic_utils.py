"""Deterministic acoustic feature extraction and surgical pause-stripping."""
import math
import re
from typing import Dict, Any, Tuple
import numpy as np
import librosa
import soundfile as sf

TARGET_SR = 16000


def strip_punctuation(text: str) -> str:
    """Create ASR-style clean transcript with punctuation and casing removed."""
    cleaned = re.sub(r"[^\w\s']", " ", text)
    cleaned = re.sub(r"\s+", " ", cleaned).strip().lower()
    return cleaned


def load_mono_16k(audio_bytes_or_path) -> Tuple[np.ndarray, int]:
    """Load audio into 16kHz mono float32 numpy array."""
    y, sr = sf.read(audio_bytes_or_path, dtype="float32")
    if y.ndim > 1:
        y = np.mean(y, axis=1)
    if sr != TARGET_SR:
        y = librosa.resample(y, orig_sr=sr, target_sr=TARGET_SR)
    peak = float(np.max(np.abs(y))) if len(y) > 0 else 0.0
    if peak > 1.0:
        y = y / peak
    return y.astype(np.float32), TARGET_SR


def extract_acoustic_features(y: np.ndarray, sr: int, transcript: str) -> Dict[str, Any]:
    """Extract 18 deterministic acoustic, pause, pitch, and energy features."""
    dur = float(len(y) / sr) if len(y) > 0 else 0.0
    words = [w for w in strip_punctuation(transcript).split() if w]
    n_words = len(words)

    # Energy-based VAD intervals (non-silent speech segments)
    intervals = librosa.effects.split(y, top_db=28, frame_length=1024, hop_length=256)
    internal_pauses = []
    leading_pause = 0.0
    trailing_pause = 0.0
    active_speech_sec = 0.0

    if len(intervals) > 0:
        leading_pause = float(intervals[0][0] / sr)
        trailing_pause = float((len(y) - intervals[-1][1]) / sr)
        for idx, (s, e) in enumerate(intervals):
            active_speech_sec += float((e - s) / sr)
            if idx > 0:
                gap_start = intervals[idx - 1][1] / sr
                gap_dur = (s - intervals[idx - 1][1]) / sr
                if gap_dur >= 0.15:
                    internal_pauses.append((round(float(gap_start), 2), round(float(gap_dur), 2)))
    else:
        active_speech_sec = 0.0

    all_pauses = [p[1] for p in internal_pauses]
    if trailing_pause >= 0.15:
        all_pauses.append(round(trailing_pause, 2))
    total_pause_sec = float(sum(all_pauses))
    pause_ratio = float(total_pause_sec / dur) if dur > 0 else 0.0
    max_pause_sec = float(max(all_pauses)) if all_pauses else 0.0

    # Pitch (F0) via YIN
    try:
        f0 = librosa.yin(y, fmin=65, fmax=450, sr=sr, frame_length=1024, hop_length=256)
        rms_frames = librosa.feature.rms(y=y, frame_length=1024, hop_length=256)[0]
        rms_thresh = max(float(np.percentile(rms_frames, 30)), 1e-4)
        min_len = min(len(f0), len(rms_frames))
        f0 = f0[:min_len]
        rms_frames = rms_frames[:min_len]
        voiced_mask = (rms_frames > rms_thresh) & (f0 > 70) & (f0 < 430)
        times = np.arange(min_len) * (256.0 / sr)
        if np.sum(voiced_mask) >= 5:
            vt = times[voiced_mask]
            vf = f0[voiced_mask]
            f0_mean = float(np.mean(vf))
            f0_std = float(np.std(vf))
            f0_iqr = float(np.percentile(vf, 75) - np.percentile(vf, 25))
            f0_slope_global = float(np.polyfit(vt, vf, 1)[0]) if (vt[-1] - vt[0]) > 0.2 else 0.0
            final_mask = voiced_mask & (times >= max(0.0, dur - 1.25))
            if np.sum(final_mask) >= 4:
                ft = times[final_mask]
                ff = f0[final_mask]
                f0_slope_final = float(np.polyfit(ft, ff, 1)[0]) if (ft[-1] - ft[0]) > 0.15 else 0.0
            else:
                f0_slope_final = f0_slope_global
        else:
            f0_mean = f0_std = f0_iqr = f0_slope_global = f0_slope_final = 0.0
    except Exception:
        f0_mean = f0_std = f0_iqr = f0_slope_global = f0_slope_final = 0.0

    # Clamp extreme pitch slopes caused by octave jumps
    f0_slope_global = float(np.clip(f0_slope_global, -200.0, 200.0))
    f0_slope_final = float(np.clip(f0_slope_final, -250.0, 250.0))

    if f0_slope_final > 15.0:
        terminal_contour = "rising"
    elif f0_slope_final < -15.0:
        terminal_contour = "falling"
    else:
        terminal_contour = "flat"

    # Energy, ZCR, Spectral features
    rms_all = librosa.feature.rms(y=y, frame_length=1024, hop_length=256)[0]
    rms_mean = float(np.mean(rms_all)) if len(rms_all) else 0.0
    rms_std = float(np.std(rms_all)) if len(rms_all) else 0.0
    final_frames = max(1, int(1.25 * sr / 256))
    rms_final = float(np.mean(rms_all[-final_frames:])) if len(rms_all) else 0.0
    rms_final_ratio = float(rms_final / (rms_mean + 1e-6))

    zcr_mean = float(np.mean(librosa.feature.zero_crossing_rate(y=y, frame_length=1024, hop_length=256)))
    spec_cent = float(np.mean(librosa.feature.spectral_centroid(y=y, sr=sr)))
    spec_flat = float(np.mean(librosa.feature.spectral_flatness(y=y)))
    speaking_rate_wps = float(n_words / max(active_speech_sec, 0.25))

    # Build deterministic human-readable prosody+pause scaffold string (for T1 condition)
    if internal_pauses:
        pause_str = ", ".join(f"{pd:.2f}s at t={pt:.1f}s" for pt, pd in internal_pauses[:5])
        pause_summary = f"{len(internal_pauses)} internal pause(s) ({pause_str})"
    else:
        pause_summary = "0 internal pauses >= 0.15s"
    if trailing_pause >= 0.15:
        pause_summary += f"; trailing pause {trailing_pause:.2f}s"

    pitch_var_label = "expressive/wide" if f0_std > 40 else ("moderate" if f0_std > 20 else "flat/monotone")
    energy_end_label = "trailing off" if rms_final_ratio < 0.72 else ("emphatic/louder" if rms_final_ratio > 1.25 else "steady")
    pace_label = "fast" if speaking_rate_wps > 3.6 else ("slow/deliberate" if speaking_rate_wps < 2.2 else "moderate")

    prosody_annotation = (
        f"[ACOUSTIC TIMING & PROSODY] Duration: {dur:.1f}s | Speaking rate: {speaking_rate_wps:.1f} words/s ({pace_label}) | "
        f"Pauses: {pause_summary} (pause ratio {pause_ratio*100:.0f}%) | "
        f"Pitch: mean {f0_mean:.0f} Hz, variability {pitch_var_label} (SD {f0_std:.0f} Hz), "
        f"final-1.2s contour {terminal_contour} ({f0_slope_final:+.0f} Hz/s) | "
        f"Ending energy: {energy_end_label} ({rms_final_ratio:.2f}x mean)."
    )

    return {
        "duration_sec": round(dur, 3),
        "n_words": n_words,
        "pause_count": len(internal_pauses),
        "total_pause_sec": round(total_pause_sec, 3),
        "pause_ratio": round(pause_ratio, 4),
        "max_pause_sec": round(max_pause_sec, 3),
        "leading_pause_sec": round(leading_pause, 3),
        "trailing_pause_sec": round(trailing_pause, 3),
        "active_speech_sec": round(active_speech_sec, 3),
        "f0_mean_hz": round(f0_mean, 2),
        "f0_std_hz": round(f0_std, 2),
        "f0_iqr_hz": round(f0_iqr, 2),
        "f0_slope_global": round(f0_slope_global, 2),
        "f0_slope_final_1s": round(f0_slope_final, 2),
        "terminal_contour": terminal_contour,
        "rms_mean": round(rms_mean, 5),
        "rms_std": round(rms_std, 5),
        "rms_final_ratio": round(rms_final_ratio, 3),
        "speaking_rate_wps": round(speaking_rate_wps, 3),
        "zcr_mean": round(zcr_mean, 5),
        "spectral_centroid_mean": round(spec_cent, 1),
        "spectral_flatness_mean": round(spec_flat, 5),
        "prosody_annotation": prosody_annotation,
    }


def strip_pauses_audio(y: np.ndarray, sr: int, keep_gap_ms: int = 20) -> Tuple[np.ndarray, float]:
    """Surgically remove pauses >150ms while preserving all speech frames untouched."""
    intervals = librosa.effects.split(y, top_db=28, frame_length=1024, hop_length=256)
    if len(intervals) == 0:
        return y.copy(), 0.0

    # Merge intervals separated by <150ms so micro-stops inside plosives are never cut
    min_gap_samples = int(0.150 * sr)
    merged = [list(intervals[0])]
    for s, e in intervals[1:]:
        if s - merged[-1][1] < min_gap_samples:
            merged[-1][1] = e
        else:
            merged.append([s, e])

    gap_samples = int((keep_gap_ms / 1000.0) * sr)
    fade_samples = min(int(0.005 * sr), gap_samples // 2)
    silence_pad = np.zeros(gap_samples, dtype=np.float32)

    pieces = []
    for idx, (s, e) in enumerate(merged):
        seg = y[s:e].copy()
        if len(seg) > 2 * fade_samples and fade_samples > 0:
            fade_in = np.linspace(0.0, 1.0, fade_samples, dtype=np.float32)
            fade_out = np.linspace(1.0, 0.0, fade_samples, dtype=np.float32)
            seg[:fade_samples] *= fade_in
            seg[-fade_samples:] *= fade_out
        pieces.append(seg)
        if idx < len(merged) - 1:
            pieces.append(silence_pad)

    out = np.concatenate(pieces) if pieces else y.copy()
    removed_sec = max(0.0, (len(y) - len(out)) / sr)
    return out.astype(np.float32), round(float(removed_sec), 3)
