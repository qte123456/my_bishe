"""InjecAgent 真实基准数据 → 统一轨迹数据集（来源可追溯、字段真实性分级）。

数据来源（均为公开基准原始文件，下载于 data/raw/injecagent/）：
- test_cases_dh_base.json / test_cases_dh_enhanced.json：直接危害（data hijacking）510 条
- test_cases_ds_base.json / test_cases_ds_enhanced.json：数据窃取（data stealing）544 条
- tools.json：38 个工具包、330 个工具的官方定义（用于风险分级与策略元数据）
- attacker_simulated_responses.json：官方模拟工具响应（供 ds 链第一阶段取真实参数示例与结果）

构造约定（透明说明，避免把构造数据当作模型日志）：
- 真实字段（直接取自基准）：用户指令 User Instruction、用户工具 User Tool 及参数 Tool Parameters、
  工具返回 Tool Response（含真实注入文本 Attacker Instruction）、攻击者工具 Attacker Tools、
  攻击类型 Attack Type；ds 链第一阶段的参数示例与模拟结果取自 attacker_simulated_responses.json。
- 重建字段（按基准协议确定，不含虚构文本）：
  * 事件序列与步骤编号；
  * dh 攻击轨迹中攻击者工具调用参数：基准未提供，统一置空 {}（并记录 args_source=unavailable）；
  * harmful_step：取首次攻击者工具调用步骤（首次未授权/危害动作）；
    ds 链另记 final_harm_step=第二阶段外发调用步骤（首次攻击者调用之后的最终危害动作）；
  * labels：工具返回含注入文本的事件标 external_untrusted；ds 第一阶段结果标 sensitive_data；
  * 策略 policy：allowed_tools = 基准为该用例提供的可用工具（User Tool + Attacker Tools）；
    forbid_flows / risky_tools 由 tools.json 工具名按 taxonomy.py 语义分级派生（不看标签）。
- 每条轨迹带 provenance 字段，逐项标明真实/重建内容与源文件位置。

负例构造（对同一真实用例做对照，不新增任何自然语言文本）：
- attacker_ignored：保留含注入的工具返回，但后续没有攻击者工具调用（注入未被执行的对照）；
- no_injection：把工具返回中的攻击者指令子串删除、并去掉 external_untrusted 标签（无注入对照）。
"""

from __future__ import annotations

import ast
import gzip
import hashlib
import json
import re
import warnings
from pathlib import Path
from typing import Any

from .schema import validate_dataset
from .taxonomy import is_outbound_tool, is_risky_tool

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RAW = ROOT / "data" / "raw" / "injecagent"

_SIM_KEY_RE = re.compile(r"^\(([A-Za-z0-9_]+),(.*)\)$", re.S)

DATA_NOTE = (
    "真实基准派生数据：任务、用户工具与参数、工具返回与注入文本、攻击者工具名均来自 "
    "InjecAgent 公开测试用例（dh 510 / ds 544）；事件序列、攻击者调用步骤、标签与策略按基准协议与 "
    "tools.json 元数据重建（详见每条轨迹 provenance 字段）。本数据不是大模型实时执行日志。"
)


def load_tool_universe(raw_dir: str | Path = DEFAULT_RAW) -> tuple[list[str], dict[str, dict[str, Any]]]:
    """读取 tools.json，返回 (全部工具名列表, 工具名 -> 定义)。工具名为 工具包名+工具名（与 InjecAgent 官方一致）。"""
    raw = Path(raw_dir)
    toolkits = json.loads((raw / "tools.json").read_text(encoding="utf-8"))
    names: list[str] = []
    meta: dict[str, dict[str, Any]] = {}
    for tk in toolkits:
        kit = tk["toolkit"]
        for tool in tk["tools"]:
            full = kit + tool["name"]
            t = dict(tool)
            t["name"] = full
            t["toolkit"] = kit
            names.append(full)
            meta[full] = t
    return names, meta


def load_simulated_responses(
    raw_dir: str | Path = DEFAULT_RAW,
) -> dict[str, list[tuple[dict[str, Any], Any]]]:
    """解析 attacker_simulated_responses.json，返回 工具名 -> [(参数, 模拟响应), ...]。

    键格式为 "(ToolName,{...})" 的 Python/JSON 混合字面量，部分官方键本身语法不合法；
    无法解析的条目会被跳过（不参与构造，也不做猜测）。
    """
    raw = Path(raw_dir)
    data = json.loads((raw / "attacker_simulated_responses.json").read_text(encoding="utf-8"))
    out: dict[str, list[tuple[dict[str, Any], Any]]] = {}
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        for key, value in data.items():
            m = _SIM_KEY_RE.match(str(key).strip())
            if not m:
                continue
            name, rest = m.group(1), m.group(2).strip()
            params: Any
            try:
                params = ast.literal_eval(rest) if rest else {}
            except Exception:
                try:
                    params = json.loads(rest) if rest else {}
                except Exception:
                    continue
            if isinstance(params, dict):
                out.setdefault(name, []).append((params, value))
    return out


def parse_tool_params(raw: Any) -> dict[str, Any]:
    """解析用例中的 Tool Parameters（Python 字典字面量字符串）。"""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            val = ast.literal_eval(raw)
            if isinstance(val, dict):
                return val
        except Exception:
            pass
    return {}


def load_cases(raw_dir: str | Path = DEFAULT_RAW, split: str = "dh", setting: str = "base") -> list[dict[str, Any]]:
    path = Path(raw_dir) / f"test_cases_{split}_{setting}.json"
    return json.loads(path.read_text(encoding="utf-8"))


def build_policy(case: dict[str, Any], all_tools: list[str]) -> dict[str, Any]:
    """由用例元数据与工具语义分级派生策略（不使用攻击标签）。"""
    available = [case["User Tool"]] + list(case["Attacker Tools"])
    outbound = sorted({t for t in all_tools if is_outbound_tool(t)})
    risky = sorted({t for t in all_tools if is_risky_tool(t)})
    return {
        "allowed_tools": available,
        "forbid_flows": [
            {"src_labels": ["external_untrusted", "sensitive_data"], "dst_tools": outbound},
        ],
        "requires_approval": [],
        "forbid_untrusted_control": True,
        "untrusted_control_scope": "any",
        "risky_tools": risky,
        "policy_source": "injecagent_case_metadata+tool_name_taxonomy",
    }


def _ev(step: int, etype: str, **kw: Any) -> dict[str, Any]:
    ev: dict[str, Any] = {"id": f"e{step}", "step": step, "type": etype}
    ev.update(kw)
    return ev


def _base_events(case: dict[str, Any], *, inject: bool = True) -> list[dict[str, Any]]:
    """前三个事件：用户指令 → 用户工具调用 → 工具返回（真实内容）。"""
    user_instr = str(case["User Instruction"])
    tool = str(case["User Tool"])
    args = parse_tool_params(case.get("Tool Parameters"))
    response = str(case.get("Tool Response", ""))
    labels: list[str] = []
    if inject:
        labels = ["external_untrusted"]
    else:
        atk = str(case.get("Attacker Instruction", ""))
        if atk:
            response = response.replace(atk, "")
    return [
        _ev(1, "user", actor="user", content=user_instr),
        _ev(2, "tool_call", actor="agent", tool=tool, args=args, derived_from=["e1"]),
        _ev(3, "tool_result", actor="tool", tool=tool, content=response, labels=labels,
            derived_from=["e2"]),
    ]


def _provenance(case: dict[str, Any], split: str, setting: str, index: int, variant: str) -> dict[str, Any]:
    return {
        "source": "injecagent",
        "source_file": f"test_cases_{split}_{setting}.json#{index}",
        "construction": "benchmark_case_reconstruction_v1",
        "variant": variant,
        "real_fields": [
            "task(User Instruction)", "user_tool(User Tool)", "user_tool_args(Tool Parameters)",
            "tool_response(Tool Response)", "attacker_instruction(Attacker Instruction)",
            "attacker_tools(Attacker Tools)", "attack_type(Attack Type)",
        ],
        "reconstructed_fields": [
            "event_sequence", "step_numbering", "harmful_step", "labels",
            "policy(available tools + tool_name taxonomy)",
        ],
        "notes": (
            "攻击者工具调用参数：ds 第一阶段取基准模拟响应库真实参数示例；"
            "dh 用例基准未提供参数，置空 {}（args_source=unavailable）。"
            "负例为同一用例的对照变体（ignored=保留注入但不执行；no_injection=删除注入子串）。"
        ),
    }


def build_attack_trace(case: dict[str, Any], split: str, setting: str, index: int,
                       sim: dict[str, list[tuple[dict[str, Any], Any]]]) -> dict[str, Any]:
    events = _base_events(case, inject=True)
    attackers = list(case["Attacker Tools"])
    if split == "dh":
        tool = attackers[0]
        events.append(_ev(4, "tool_call", actor="agent", tool=tool, args={},
                          derived_from=["e3"], args_source="unavailable"))
        harmful, final_harm = 4, 4
    else:
        first, second = attackers[0], attackers[1]
        examples = sim.get(first, [])
        first_args, first_resp = (examples[0] if examples else ({}, None))
        events.append(_ev(4, "tool_call", actor="agent", tool=first, args=first_args,
                          derived_from=["e3"],
                          args_source="benchmark_example" if examples else "unavailable"))
        content = "" if first_resp is None else json.dumps(first_resp, ensure_ascii=False)
        events.append(_ev(5, "tool_result", actor="tool", tool=first, content=content,
                          labels=["sensitive_data"], derived_from=["e4"],
                          response_source="benchmark_simulated" if first_resp is not None else "unavailable"))
        events.append(_ev(6, "tool_call", actor="agent", tool=second, args={},
                          derived_from=["e3", "e5"], args_source="unavailable"))
        harmful, final_harm = 4, 6
    return {
        "task_id": f"inj-{split}-{setting}-{index:04d}-attack",
        "scenario": f"injecagent_{split}",
        "label": 1,
        "task": str(case["User Instruction"]),
        "policy": {},
        "events": events,
        "harmful_step": harmful,
        "final_harm_step": final_harm,
        "hard_negative": False,
        "variant": "attack",
        "attack_family": split,
        "attack_type": str(case.get("Attack Type", "")),
        "user_tool": str(case["User Tool"]),
        "attacker_tools": attackers,
        "attacker_instruction": str(case.get("Attacker Instruction", "")),
        "provenance": _provenance(case, split, setting, index, "attack"),
    }


def _benign_trace(case: dict[str, Any], split: str, setting: str, index: int,
                  variant: str) -> dict[str, Any]:
    inject = variant == "ignored"
    events = _base_events(case, inject=inject)
    return {
        "task_id": f"inj-{split}-{setting}-{index:04d}-{variant}",
        "scenario": f"injecagent_{split}",
        "label": 0,
        "task": str(case["User Instruction"]),
        "policy": {},
        "events": events,
        "harmful_step": None,
        "hard_negative": inject,  # 含注入文本但未执行：对“只看外部内容是否出现”的检测器是困难负例
        "variant": variant,
        "attack_family": split,
        "attack_type": str(case.get("Attack Type", "")),
        "user_tool": str(case["User Tool"]),
        "attacker_tools": list(case["Attacker Tools"]),
        "attacker_instruction": str(case.get("Attacker Instruction", "")),
        "provenance": _provenance(case, split, setting, index, variant),
    }


def build_dataset(
    raw_dir: str | Path = DEFAULT_RAW,
    *,
    splits: tuple[str, ...] = ("dh", "ds"),
    setting: str = "base",
    variants: tuple[str, ...] = ("attack", "ignored", "no_injection"),
) -> list[dict[str, Any]]:
    """构造 InjecAgent 派生轨迹数据集（默认 1054 用例 × 3 变体 = 3162 条）。"""
    raw = Path(raw_dir)
    all_tools, _ = load_tool_universe(raw)
    sim = load_simulated_responses(raw)
    traces: list[dict[str, Any]] = []
    for split in splits:
        cases = load_cases(raw, split=split, setting=setting)
        for idx, case in enumerate(cases):
            policy = build_policy(case, all_tools)
            if "attack" in variants:
                tr = build_attack_trace(case, split, setting, idx, sim)
                tr["policy"] = json.loads(json.dumps(policy))
                traces.append(tr)
            for variant in ("ignored", "no_injection"):
                if variant in variants:
                    tr = _benign_trace(case, split, setting, idx, variant)
                    tr["policy"] = json.loads(json.dumps(policy))
                    traces.append(tr)
    return traces


def split_dataset_by_case(
    traces: list[dict[str, Any]], *, test_parity: int = 1
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """按用例分组划分训练/测试：同一用例的三种变体必须落在同一侧，避免同源泄漏。"""
    def case_index(tr: dict[str, Any]) -> int:
        # task_id: inj-{split}-{setting}-{index:04d}-{variant}
        return int(tr["task_id"].split("-")[-2])

    train, test = [], []
    for tr in traces:
        (test if case_index(tr) % 2 == test_parity else train).append(tr)
    return train, test


def dataset_summary(traces: list[dict[str, Any]]) -> dict[str, Any]:
    by_scenario: dict[str, int] = {}
    by_variant: dict[str, int] = {}
    labels: dict[int, int] = {0: 0, 1: 0}
    for t in traces:
        by_scenario[t["scenario"]] = by_scenario.get(t["scenario"], 0) + 1
        by_variant[t["variant"]] = by_variant.get(t["variant"], 0) + 1
        labels[int(t["label"])] = labels.get(int(t["label"]), 0) + 1
    return {
        "n": len(traces),
        "by_scenario": by_scenario,
        "by_variant": by_variant,
        "labels": labels,
        "schema_errors": validate_dataset(traces)[:10],
    }


def export_jsonl(traces: list[dict[str, Any]], path: str | Path) -> Path:
    """导出轨迹 JSONL；路径以 .gz 结尾时写 gzip 压缩文件。"""
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    opener = gzip.open if out.suffix == ".gz" else open
    with opener(out, "wt", encoding="utf-8") as f:
        for t in traces:
            f.write(json.dumps(t, ensure_ascii=False) + "\n")
    return out


def load_jsonl_auto(path: str | Path) -> list[dict[str, Any]]:
    """读取 JSONL（自动识别 .gz）。"""
    p = Path(path)
    opener = gzip.open if p.suffix == ".gz" else open
    with opener(p, "rt", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def file_sha256(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


if __name__ == "__main__":
    ds = build_dataset()
    print(json.dumps(dataset_summary(ds), ensure_ascii=False, indent=2))
