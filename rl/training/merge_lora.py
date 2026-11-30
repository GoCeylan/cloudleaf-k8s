#!/usr/bin/env python3
"""
Merge a trained Cloudleaf LoRA adapter into base thinkingmachines/Inkling-2-Mini.

Matches the exact PEFT merge snippet from harness-hub/Inkling-2-Mini-pi-adapted.
"""

from __future__ import annotations

import argparse
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description="Merge Cloudleaf LoRA adapter into base Inkling-2-Mini.")
    parser.add_argument("--base-model", default="thinkingmachines/Inkling-2-Mini")
    parser.add_argument("--adapter-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, default=Path("./Inkling-2-Mini-cloudleaf-merged"))
    args = parser.parse_args()

    import torch
    from peft import PeftModel
    from transformers import AutoModelForImageTextToText, AutoTokenizer

    base = AutoModelForImageTextToText.from_pretrained(
        args.base_model,
        dtype=torch.bfloat16,
        device_map="cpu",
    )
    model = PeftModel.from_pretrained(base, str(args.adapter_dir)).merge_and_unload()
    model.save_pretrained(str(args.output_dir))
    AutoTokenizer.from_pretrained(args.base_model).save_pretrained(str(args.output_dir))
    print(f"Merged standalone checkpoint saved to {args.output_dir}")


if __name__ == "__main__":
    main()
