"""Audio-Sanity Verification Audit: Can each model accurately transcribe the WAVs?

Verifies that the audio frontend/processor/encoder actually hears speech cleanly
(proving low prosody scores are genuine model behavior, NOT a broken audio pipeline).
"""
import argparse
import json
from pathlib import Path
from run_eval import load_runner, MODEL_REGISTRY

BASE_DIR = Path(__file__).resolve().parent
MANIFEST_PATH = BASE_DIR / "corpus_manifest.jsonl"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True, choices=list(MODEL_REGISTRY.keys()))
    args = ap.parse_args()

    items = [json.loads(ln) for ln in open(MANIFEST_PATH)]
    samples = []
    for tr in ["ami_next", "mustard_intent", "expresso_stance"]:
        sub = [x for x in items if x["track"] == tr]
        samples.extend(sub[:2])

    runner = load_runner(args.model)
    print(f"\n=== AUDIO-HEARING SANITY AUDIT: {args.model} ===")
    for it in samples:
        wav = str(BASE_DIR / it["wav_full"])
        asr = runner.infer("Transcribe the spoken words in this audio clip verbatim.", wav, max_tokens=80)
        tone = runner.infer("Describe the speaker's vocal tone, emotion, and any pauses in one short sentence.", wav, max_tokens=60)
        print(f"\n[{it['id']} | {it['track']} | gold={it['gold_label']}]")
        print(f"  TRUE TEXT : {it['transcript_raw']!r}")
        print(f"  MODEL ASR : {asr.strip()!r}")
        print(f"  MODEL TONE: {tone.strip()!r}")


if __name__ == "__main__":
    main()
