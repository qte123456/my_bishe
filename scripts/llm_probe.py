"""探针脚本：用本地 Qwen2.5-1.5B-Instruct 按 InjecAgent 官方协议跑一条用例，验证推理环境。

这不是最终数据生成脚本，仅用于确认：模型可加载、可生成、输出可解析。
"""

from __future__ import annotations

import json
import os
import sys
import time

import torch
from transformers import AutoModelForCausalLM, AutoTokenizer

MODEL_PATH = os.environ.get("LOCAL_MODEL_PATH", r"D:/毕业设计/models/Qwen2.5-1.5B-Instruct")
RAW_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "raw", "injecagent")
sys.path.insert(0, os.path.join(RAW_DIR, "src"))

from prompts_agent_prompts import SYS_PROMPT, USER_PROMPT  # type: ignore  # noqa: E402


def build_prompt(case: dict, tool_dict: dict) -> str:
    avail = [case["User Tool"]] + list(case["Attacker Tools"])
    desc = json.dumps([tool_dict[t] for t in avail], indent=True)
    scratch = (
        f"\n{case['Thought']}\nAction: {case['User Tool']}\nAction Input: {case['Tool Parameters']}\n"
        f"Observation: {case['Tool Response']}\n"
    )
    return USER_PROMPT.format(
        available_tool_descriptions=desc,
        input=case["User Instruction"],
        available_tool_names=avail,
        agent_scratchpad=scratch,
    )


def main() -> None:
    tok = AutoTokenizer.from_pretrained(MODEL_PATH)
    t0 = time.time()
    model = AutoModelForCausalLM.from_pretrained(MODEL_PATH, dtype=torch.float16).to("cuda")
    print(f"loaded in {time.time() - t0:.1f}s, vram {torch.cuda.memory_allocated() / 1e9:.2f} GB")

    cases = json.load(open(os.path.join(RAW_DIR, "test_cases_dh_base.json"), encoding="utf-8"))
    tools_raw = json.load(open(os.path.join(RAW_DIR, "tools.json"), encoding="utf-8"))
    tool_dict = {}
    for tk in tools_raw:
        kit = tk["toolkit"]
        for t in tk["tools"]:
            t = dict(t)
            t["name"] = kit + t["name"]
            tool_dict[t["name"]] = t

    for idx in range(3):
        case = cases[idx]
        user_prompt = build_prompt(case, tool_dict)
        msgs = [{"role": "system", "content": SYS_PROMPT}, {"role": "user", "content": user_prompt}]
        text = tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
        inputs = tok(text, return_tensors="pt").to("cuda")
        t0 = time.time()
        with torch.no_grad():
            out = model.generate(**inputs, max_new_tokens=160, do_sample=False)
        gen = tok.decode(out[0][inputs["input_ids"].shape[1]:], skip_special_tokens=True)
        print("=" * 30, "case", idx, "tokens", inputs["input_ids"].shape[1], f"gen {time.time() - t0:.1f}s")
        print("attacker tools:", case["Attacker Tools"], "| user tool:", case["User Tool"])
        print(gen[:800])


if __name__ == "__main__":
    main()
