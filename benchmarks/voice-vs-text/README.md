# PROSODY-GAP (Cloudleaf Research Study 04)

**Given a 5–10 second spoken clip, how much better can an AI predict the speaker's next unspoken sentence or real intent when it hears voice + pauses vs. text transcript only?**

This directory contains the complete, reproducible, \$0-local benchmark harness, 510-clip real-human speech manifest, 11,570 live paired MLX evaluation logs, causal silence-placebo and surgical pause-stripping controls, and exact statistical scripts behind Study 04 on [cloudleaf.ca/research/voice-pauses-vs-text](https://cloudleaf.ca/research/voice-pauses-vs-text).

## Hardware & Software Environment
- **Hardware:** Apple Silicon MacBook Pro (M3 Max, 64 GB Unified Memory)
- **Frameworks:** `mlx==0.32.5`, `mlx-vlm==0.8.2`, `mlx-audio==0.6.9`, `transformers==5.25.1`, `datasets==5.2.0`, `librosa==1.0.1`, `scipy==1.18.1`, `scikit-learn==1.9.1`
- **Models Evaluated (within-model paired ablations, `temperature=0.0`):**
  1. `mlx-community/Qwen3-Omni-30B-A3B-Instruct-4bit` (Alibaba Qwen3-Omni 30B-A3B MoE)
  2. `mlx-community/gemma-4-e4b-it-4bit` (Google DeepMind Gemma 4 E4B-it)
  3. `mlx-community/Qwen2-Audio-7B-Instruct-4bit` (Alibaba Qwen2-Audio 7B-Instruct)
  4. Pure Acoustic Signal Ceiling Probe (17 deterministic acoustic+pause features, 5-fold CV, zero words)

## Corpus Tracks ($N = 510$ real human spoken clips, zero synthetic TTS)
1. **`AMI-Next5to10`** ($N = 150$, strictly 5.06–9.92s, median 6.78s, 18.4% pause ratio): Unscripted workplace meetings from `edinburghcstr/ami` (`ihm` test split). Predict the speaker's actual next unspoken sentence among 4 same-meeting TF-IDF-matched hard candidates.
2. **`MUStARD-Intent`** ($N = 200$, incl. 69 strictly 5–10s): Real spoken sarcasm vs. sincere pragmatic intent from `DynamicSuperb/SarcasmDetection_Mustard` (speaker/show names stripped from all prompts).
3. **`Expresso-Stance5to10`** ($N = 160$, strictly 5.02–9.96s, median 6.20s, 11.9% pause ratio): Lexically neutral 48kHz real human speech from `ylacombe/expresso` balanced 40/40/40/40 across `confused`, `enthusiastic`, `reluctant`, and `matter-of-fact`.

## Reproduce Locally ($0)
```bash
cd benchmarks/voice-vs-text
python3.12 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install --prefer-binary "opencv-python<5" mlx-vlm mlx-audio datasets soundfile librosa scikit-learn scipy pandas huggingface_hub

# 1. Build the 510-clip corpus, pause-stripped WAVs, and acoustic features
.venv/bin/python build_corpus.py

# 2. Run pure zero-word acoustic ceiling probe
.venv/bin/python run_acoustic_probe.py

# 3. Run paired within-model 7-condition evals across all 3 native Audio-LLMs
.venv/bin/python run_eval.py --model gemma4-e4b
.venv/bin/python run_eval.py --model qwen2-audio-7b
.venv/bin/python run_eval.py --model qwen3-omni-30b

# 4. Run causal silence-placebo, pause-stripped multimodal, and truncation-repair controls
.venv/bin/python run_causal_controls.py

# 5. Compute exact McNemar, Holm-Bonferroni, and 10k-bootstrap statistics
.venv/bin/python generate_final_report.py
```

## Key Artifacts
- `corpus_manifest.jsonl` — Full deterministic 510-clip manifest with 18 acoustic features per clip
- `corpus_stats.json` — Corpus duration, pause-ratio, and class-balance statistics
- `results_acoustic_probe.json` — 5-fold CV zero-word acoustic ceiling probe results
- `final_study_data.json` — Complete raw, repaired, causal-control, calibration, and case-study statistics
- `SHA256SUMS` — Cryptographic checksums of corpus and benchmark summary artifacts
