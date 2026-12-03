"""Paired Within-Model Audio vs. Pause-Stripped vs. Text-Only Evaluation Harness.

Evaluates the exact same native Audio-LLM weights across 7 controlled conditions:
  - T0_clean         : Raw ASR-style transcript only (no punctuation)
  - T0_punct         : Human-punctuated transcript only
  - T1_pause         : Transcript + deterministic acoustic/pause metadata tags
  - A0_voice_pauses  : Native raw audio only (voice + natural pauses, no transcript)
  - A_nopause        : Surgically pause-stripped audio only (voice WITHOUT pauses >150ms)
  - A1_multimodal    : Native raw audio (voice + pauses) + transcript
  - A2_listen_first  : Native raw audio + transcript + Acoustic-First CoT scaffold

Supports:
  - gemma4-e4b      (mlx-community/gemma-4-e4b-it-4bit via mlx_vlm)
  - qwen2-audio-7b  (mlx-community/Qwen2-Audio-7B-Instruct-4bit via mlx_audio)
  - qwen3-omni-30b  (mlx-community/Qwen3-Omni-30B-A3B-Instruct-4bit via mlx_vlm)
"""
import argparse
import gc
import json
import re
import sys
import time
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple

import mlx.core as mx

BASE_DIR = Path(__file__).resolve().parent
MANIFEST_PATH = BASE_DIR / "corpus_manifest.jsonl"
RESULTS_DIR = BASE_DIR / "results"

MODEL_REGISTRY = {
    "gemma4-e4b": {
        "repo": "mlx-community/gemma-4-e4b-it-4bit",
        "backend": "mlx_vlm",
        "display": "Gemma 4 E4B-it (4-bit MLX)",
    },
    "qwen2-audio-7b": {
        "repo": "mlx-community/Qwen2-Audio-7B-Instruct-4bit",
        "backend": "mlx_audio_qwen2",
        "display": "Qwen2-Audio-7B-Instruct (4-bit MLX)",
    },
    "qwen3-omni-30b": {
        "repo": "mlx-community/Qwen3-Omni-30B-A3B-Instruct-4bit",
        "backend": "mlx_vlm",
        "display": "Qwen3-Omni-30B-A3B-Instruct (4-bit MLX)",
    },
}

ALL_CONDITIONS = [
    "T0_clean",
    "T0_punct",
    "T1_pause",
    "A0_voice_pauses",
    "A_nopause",
    "A1_multimodal",
    "A2_listen_first",
]


def build_prompt(item: Dict[str, Any], condition: str) -> Tuple[str, Optional[str]]:
    """Return (prompt_text, audio_path_or_None) for a clip and condition."""
    track = item["track"]
    opts = item["options"]
    valid_letters = list(opts.keys())
    opts_block = "\n".join(f"{k}. {v}" for k, v in opts.items())

    if track == "ami_next":
        task_q = (
            "Task: This is a 5-10 second spoken clip from a real workplace meeting, cut right before "
            "the speaker's next unspoken sentence. Which option below is the speaker's ACTUAL next sentence?"
        )
    elif track == "mustard_intent":
        task_q = (
            "Task: Determine the speaker's REAL pragmatic intent in this spoken clip — "
            "are they being SARCASTIC (ironic/mocking) or SINCERE (literal/genuine)?"
        )
    elif track == "expresso_stance":
        task_q = (
            "Task: Determine the speaker's REAL communicative stance / vocal intent in this 5-10 second spoken clip."
        )
    else:
        raise ValueError(f"Unknown track: {track}")

    audio_path = None
    if condition == "T0_clean":
        evidence = f'Spoken clip transcript (raw ASR, punctuation stripped):\n"{item["transcript_clean"]}"'
    elif condition == "T0_punct":
        evidence = f'Spoken clip transcript:\n"{item["transcript_raw"]}"'
    elif condition == "T1_pause":
        evidence = (
            f'Spoken clip transcript:\n"{item["transcript_raw"]}"\n'
            f'{item["acoustics"]["prosody_annotation"]}'
        )
    elif condition == "A0_voice_pauses":
        audio_path = str(BASE_DIR / item["wav_full"])
        evidence = "Listen carefully to the speaker's voice, tone, pitch, emphasis, and pauses in the audio clip."
    elif condition == "A_nopause":
        audio_path = str(BASE_DIR / item["wav_nopause"])
        evidence = "Listen carefully to the speaker's voice, tone, pitch, emphasis, and pauses in the audio clip."
    elif condition == "A1_multimodal":
        audio_path = str(BASE_DIR / item["wav_full"])
        evidence = (
            "Listen carefully to the speaker's voice, tone, pitch, emphasis, and pauses in the audio clip.\n"
            f'Transcript: "{item["transcript_raw"]}"'
        )
    elif condition == "A2_listen_first":
        audio_path = str(BASE_DIR / item["wav_full"])
        evidence = (
            "Listen carefully to the speaker's voice, tone, pitch contour, hesitations, and pauses in the audio clip.\n"
            f'Transcript: "{item["transcript_raw"]}"'
        )
    else:
        raise ValueError(f"Unknown condition: {condition}")

    letters_str = ", ".join(valid_letters)
    if condition == "A2_listen_first":
        ending = (
            "First, write one concise line starting with ACOUSTICS: describing the speaker's pauses, "
            "pitch/tone, and vocal subtext.\n"
            f"Then on the final line write ONLY: ANSWER: <letter> (where <letter> is one of {letters_str})."
        )
    else:
        ending = f"Reply with ONLY the single capital letter ({letters_str}) for your answer."

    prompt = f"{task_q}\n\n{evidence}\n\nOptions:\n{opts_block}\n\n{ending}"
    return prompt, audio_path


def parse_answer(raw_text: str, track: str, valid_letters: List[str]) -> Tuple[Optional[str], bool]:
    """Deterministically parse model output into one of valid_letters."""
    txt = (raw_text or "").strip()
    if not txt:
        return None, False

    # Strip special/thought tags (Gemma 4 thought blocks, Qwen3-Omni stray chat tokens)
    cleaned = re.sub(r"<\|thought\|>.*?<\|thought\|>", "", txt, flags=re.DOTALL)
    cleaned = re.sub(r"<\|channel>thought.*?<channel\|>", "", cleaned, flags=re.DOTALL)
    cleaned = re.sub(r"<\|(?:endoftext|im_start|im_end)\|>", " ", cleaned)
    cleaned = re.sub(r"(?i)^\s*assistant\s*:\s*", "", cleaned).strip()
    if not cleaned:
        cleaned = txt

    # 1. Explicit ANSWER: X
    m = re.findall(r"(?i)\bANSWER\s*[:\-]\s*\(?([A-D])\)?\b", cleaned)
    if m and m[-1].upper() in valid_letters:
        return m[-1].upper(), True

    # 2. Exact single letter or leading letter "A" / "A." / "(A)"
    m = re.match(r"^\s*\(?([A-D])\)?(?:[\.\:\)\s]|$)", cleaned)
    if m and m.group(1).upper() in valid_letters:
        return m.group(1).upper(), True

    # 3. Last standalone letter on the final non-empty line
    lines = [ln.strip() for ln in cleaned.splitlines() if ln.strip()]
    if lines:
        last = lines[-1]
        m = re.search(r"(?:^|\b)\(?([A-D])\)?\.?$", last)
        if m and m.group(1).upper() in valid_letters:
            return m.group(1).upper(), True

    # 4. Track-specific explicit label keyword fallback
    up = cleaned.upper()
    if track == "mustard_intent":
        has_sarc = "SARCASTIC" in up or "SARCASM" in up or "IRONIC" in up
        has_sinc = "SINCERE" in up or "LITERAL" in up or "GENUINE" in up
        if has_sarc and not has_sinc:
            return "A", True
        if has_sinc and not has_sarc:
            return "B", True
    elif track == "expresso_stance":
        hits = []
        if "CONFUSED" in up or "UNCERTAIN" in up or "PUZZLED" in up:
            hits.append("A")
        if "ENTHUSIASTIC" in up or "HAPPY" in up or "UPBEAT" in up:
            hits.append("B")
        if "RELUCTANT" in up or "SAD" in up or "DEJECTED" in up or "SORROWFUL" in up:
            hits.append("C")
        if "MATTER-OF-FACT" in up or "NEUTRAL" in up or "DEFAULT" in up:
            hits.append("D")
        if len(hits) == 1:
            return hits[0], True

    # 5. Any bolded or final single option letter
    m_all = re.findall(r"\b([A-D])\b", cleaned)
    valid_hits = [c for c in m_all if c in valid_letters]
    if valid_hits:
        return valid_hits[-1], True

    return None, False


class MlxVlmRunner:
    def __init__(self, repo: str):
        from mlx_vlm import load, generate
        from mlx_vlm.prompt_utils import apply_chat_template

        self._generate = generate
        self._apply_chat_template = apply_chat_template
        t0 = time.time()
        self.model, self.processor = load(repo)
        self.config = self.model.config
        print(f"Loaded {repo} via mlx_vlm in {time.time() - t0:.1f}s", flush=True)

    def infer(self, prompt: str, audio_path: Optional[str], max_tokens: int) -> str:
        num_audios = 1 if audio_path is not None else 0
        # Disable thinking mode on models that support enable_thinking=False for clean deterministic output
        try:
            formatted = self._apply_chat_template(
                self.processor,
                self.config,
                prompt,
                num_audios=num_audios,
                enable_thinking=False,
            )
        except TypeError:
            formatted = self._apply_chat_template(
                self.processor,
                self.config,
                prompt,
                num_audios=num_audios,
            )

        kwargs = {
            "max_tokens": max_tokens,
            "temperature": 0.0,
            "verbose": False,
        }
        if audio_path is not None:
            kwargs["audio"] = audio_path
        res = self._generate(self.model, self.processor, formatted, **kwargs)
        return res.text if hasattr(res, "text") else str(res)


class Qwen2AudioRunner:
    def __init__(self, repo: str):
        from mlx_audio.stt.utils import load_model
        from mlx_audio.lm.generate import generate_step
        from mlx_audio.lm.sample_utils import make_sampler

        self._generate_step = generate_step
        self._sampler = make_sampler(0.0)
        t0 = time.time()
        self.model = load_model(repo)
        self.tokenizer = self.model._processor.tokenizer
        print(f"Loaded {repo} via mlx_audio in {time.time() - t0:.1f}s", flush=True)

    def infer(self, prompt: str, audio_path: Optional[str], max_tokens: int) -> str:
        if audio_path is not None:
            res = self.model.generate(
                audio_path,
                prompt=prompt,
                max_tokens=max_tokens,
                temperature=0.0,
                verbose=False,
            )
            return res.text

        # Exact within-model text-only inference (identical weights, chat template, greedy sampler)
        chat = [{"role": "user", "content": prompt}]
        p_str = self.tokenizer.apply_chat_template(
            chat, tokenize=False, add_generation_prompt=True
        )
        p_ids = mx.array(self.tokenizer.encode(p_str))
        embeds = self.model.language_model.model.embed_tokens(p_ids[None])
        mx.eval(embeds)

        eos_id = self.tokenizer.eos_token_id
        toks = []
        for tok_id, _ in self._generate_step(
            prompt=p_ids,
            input_embeddings=embeds.squeeze(0),
            model=self.model,
            max_tokens=max_tokens,
            sampler=self._sampler,
        ):
            if tok_id == eos_id:
                break
            toks.append(tok_id)
        return self.tokenizer.decode(toks, skip_special_tokens=True)


def load_runner(model_key: str):
    meta = MODEL_REGISTRY[model_key]
    if meta["backend"] == "mlx_vlm":
        return MlxVlmRunner(meta["repo"])
    elif meta["backend"] == "mlx_audio_qwen2":
        return Qwen2AudioRunner(meta["repo"])
    raise ValueError(f"Unknown backend: {meta['backend']}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True, choices=list(MODEL_REGISTRY.keys()))
    ap.add_argument("--conditions", nargs="+", default=ALL_CONDITIONS, choices=ALL_CONDITIONS)
    ap.add_argument("--tracks", nargs="+", default=["ami_next", "mustard_intent", "expresso_stance"])
    ap.add_argument("--limit", type=int, default=0, help="Optional per-track clip limit for quick tests")
    args = ap.parse_args()

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    all_items = [json.loads(ln) for ln in open(MANIFEST_PATH)]
    items = []
    for tr in args.tracks:
        sub = [x for x in all_items if x["track"] == tr]
        if args.limit > 0:
            sub = sub[: args.limit]
        items.extend(sub)

    print(f"=== Model={args.model} | Clips={len(items)} | Conditions={args.conditions} ===", flush=True)
    runner = load_runner(args.model)

    for cond in args.conditions:
        out_path = RESULTS_DIR / f"{args.model}__{cond}.jsonl"
        done_ids = set()
        if out_path.exists():
            for ln in open(out_path):
                if ln.strip():
                    done_ids.add(json.loads(ln)["id"])

        remaining = [it for it in items if it["id"] not in done_ids]
        print(f"\n--- [{args.model}] condition={cond} | total={len(items)}, already_done={len(done_ids)}, remaining={len(remaining)} ---", flush=True)
        if not remaining:
            continue

        max_toks = 110 if cond == "A2_listen_first" else 24
        t_cond = time.time()
        correct_so_far = 0
        count_so_far = 0

        with open(out_path, "a") as fout:
            for idx, it in enumerate(remaining, 1):
                prompt, audio_path = build_prompt(it, cond)
                t0 = time.time()
                try:
                    raw = runner.infer(prompt, audio_path, max_tokens=max_toks)
                    err = None
                except Exception as e:
                    raw = ""
                    err = str(e)
                latency = round(time.time() - t0, 3)

                valid_letters = list(it["options"].keys())
                pred, parse_ok = parse_answer(raw, it["track"], valid_letters)
                is_correct = bool(pred == it["gold"])
                correct_so_far += int(is_correct)
                count_so_far += 1

                rec = {
                    "id": it["id"],
                    "track": it["track"],
                    "model": args.model,
                    "condition": cond,
                    "gold": it["gold"],
                    "pred": pred,
                    "correct": is_correct,
                    "parse_ok": parse_ok,
                    "latency_sec": latency,
                    "raw_output": raw.strip()[:400],
                    "error": err,
                }
                fout.write(json.dumps(rec, ensure_ascii=False) + "\n")
                fout.flush()

                if idx % 25 == 0 or idx == len(remaining):
                    elapsed = time.time() - t_cond
                    rate = idx / max(elapsed, 1e-3)
                    eta = (len(remaining) - idx) / max(rate, 1e-3)
                    print(
                        f"  [{args.model} | {cond}] {idx}/{len(remaining)} "
                        f"acc={correct_so_far/count_so_far*100:.1f}% "
                        f"({rate:.2f} clips/s, ETA {eta:.0f}s)",
                        flush=True,
                    )

        mx.clear_cache()
        gc.collect()

    print(f"\n=== Completed {args.model} ===", flush=True)


if __name__ == "__main__":
    main()
