# -*- coding: utf-8 -*-
"""
PEFT LoRA SFT 入口。

依赖（可选，不装不影响 Gate/Harness）：
  pip install "transformers>=4.40" "peft>=0.11" datasets accelerate

说明：
- 用于验证「轨迹 → LoRA → 适配模型」管线；demo 数据仅证明可跑通。
- 微调后的模型通过 OpenAI 兼容服务接入 Agent Guard，PermissionGuard 不变。
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def _flatten_messages(messages: list[dict]) -> list[dict]:
    """把 tool_calls / tool 角色压成 chat template 可吃的文本轮次。"""
    rendered: list[dict] = []
    for message in messages:
        role = message.get("role")
        if role == "assistant" and message.get("tool_calls"):
            chunks = []
            for call in message["tool_calls"]:
                fn = call.get("function") or {}
                raw_args = fn.get("arguments") or {}
                if isinstance(raw_args, str):
                    try:
                        raw_args = json.loads(raw_args)
                    except json.JSONDecodeError:
                        raw_args = {}
                chunks.append(
                    "<tool_call>\n"
                    + json.dumps(
                        {"name": fn.get("name"), "arguments": raw_args},
                        ensure_ascii=False,
                    )
                    + "\n</tool_call>"
                )
            content = "\n".join(chunks)
            if message.get("content"):
                content = str(message["content"]) + "\n" + content
            rendered.append({"role": "assistant", "content": content})
            continue
        if role == "tool":
            rendered.append(
                {
                    "role": "user",
                    "content": "Tool result (untrusted data):\n"
                    + str(message.get("content") or ""),
                }
            )
            continue
        rendered.append(
            {"role": role, "content": str(message.get("content") or "")}
        )
    return rendered


def _load_texts(path: Path, tokenizer=None) -> list[str]:
    texts: list[str] = []
    with path.open(encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            record = json.loads(line)
            messages = _flatten_messages(record["messages"])
            if tokenizer is not None and hasattr(tokenizer, "apply_chat_template"):
                try:
                    texts.append(
                        tokenizer.apply_chat_template(
                            messages,
                            tokenize=False,
                            add_generation_prompt=False,
                        )
                    )
                    continue
                except Exception:  # noqa: BLE001 - 回退到 JSON 序列化
                    pass
            texts.append(json.dumps(messages, ensure_ascii=False))
    if not texts:
        raise SystemExit(f"no records in {path}")
    return texts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LoRA SFT for tool-calling adaptation")
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--base-model", default="Qwen/Qwen2.5-0.5B-Instruct")
    parser.add_argument("--output-dir", type=Path, default=Path("artifacts/lora-toolcall"))
    parser.add_argument("--max-steps", type=int, default=30)
    parser.add_argument("--lr", type=float, default=2e-4)
    parser.add_argument("--lora-r", type=int, default=8)
    parser.add_argument("--dry-run", action="store_true", help="只校验数据与依赖，不训练")
    args = parser.parse_args(argv)

    try:
        import torch
        from datasets import Dataset
        from peft import LoraConfig, TaskType, get_peft_model
        from transformers import (
            AutoModelForCausalLM,
            AutoTokenizer,
            DataCollatorForLanguageModeling,
            Trainer,
            TrainingArguments,
        )
    except ImportError as exc:
        # dry-run / 无依赖时仍先校验 JSONL 可读
        try:
            preview = _load_texts(args.data)
            print(f"loaded {len(preview)} records from {args.data}")
        except Exception:
            pass
        print(
            "缺少训练依赖。请安装: pip install transformers peft datasets accelerate\n"
            f"详情: {exc}",
            file=sys.stderr,
        )
        return 2

    if args.dry_run:
        preview = _load_texts(args.data)
        print(f"loaded {len(preview)} records from {args.data}")
        print("dry-run ok: dependencies importable, data readable")
        return 0

    tokenizer = AutoTokenizer.from_pretrained(args.base_model, trust_remote_code=True)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token
    texts = _load_texts(args.data, tokenizer=tokenizer)
    print(f"loaded {len(texts)} records from {args.data}")

    model = AutoModelForCausalLM.from_pretrained(
        args.base_model,
        torch_dtype=torch.float16 if torch.cuda.is_available() else torch.float32,
        trust_remote_code=True,
    )
    lora = LoraConfig(
        task_type=TaskType.CAUSAL_LM,
        r=args.lora_r,
        lora_alpha=args.lora_r * 2,
        lora_dropout=0.05,
        target_modules=["q_proj", "v_proj"],
    )
    model = get_peft_model(model, lora)
    model.print_trainable_parameters()

    def tokenize(batch):
        return tokenizer(
            batch["text"],
            truncation=True,
            max_length=1024,
            padding=False,
        )

    ds = Dataset.from_dict({"text": texts}).map(tokenize, batched=True, remove_columns=["text"])
    args.output_dir.mkdir(parents=True, exist_ok=True)
    training_args = TrainingArguments(
        output_dir=str(args.output_dir),
        max_steps=args.max_steps,
        per_device_train_batch_size=1,
        learning_rate=args.lr,
        logging_steps=5,
        save_steps=args.max_steps,
        report_to=[],
        fp16=torch.cuda.is_available(),
    )
    trainer = Trainer(
        model=model,
        args=training_args,
        train_dataset=ds,
        data_collator=DataCollatorForLanguageModeling(tokenizer, mlm=False),
    )
    trainer.train()
    trainer.save_model(str(args.output_dir))
    tokenizer.save_pretrained(str(args.output_dir))
    print(f"saved adapter to {args.output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
