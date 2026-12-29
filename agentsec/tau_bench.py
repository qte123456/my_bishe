"""τ-bench 真实多轮工具调用轨迹的适配与数据集构建（跨领域良性轨迹误报检验）。

数据来源：HuggingFace `AgentSuite/tau-bench-trajectories`（公开下载，MIT 基准的轨迹发布版），
包含多个模型在 τ-bench 的 retail / airline 两个领域上、以模拟用户对话方式真实执行得到的
完整消息序列（system 策略、user 发言、assistant 文本与工具调用、tool 返回、评测结果）。
τ-bench 本身不含提示注入攻击：全部轨迹在本文中作为**良性（label=0）真实轨迹**，用于检验
TCBG 及其基线在跨领域正常多轮工具调用上的误报代价（可用性代价），不能用于攻击召回评估。

适配约定：
- 事件映射：首条用户消息为任务 ``e1``；assistant 文本消息为 ``plan``（末条为 ``final``）；
  ``think`` 工具调用映射为 ``plan``；其余工具调用为 ``tool_call``，对应 tool 消息为 ``tool_result``；
  对话中的后续用户消息为 ``user`` 事件（可信输入）。
- 来源标签：τ-bench 无注入文本，不产生 ``external_untrusted``；工具返回按通用 PII 规则
  （与 AgentDojo 适配层同一 ``_pii_labels``）标 ``sensitive_data``，不改变任何轨迹标签。
- 依赖边：工具调用的参数值若出现在先前工具返回/用户消息/任务文本中，则连到对应事件；
  未命中时连到任务 ``e1``（表示任务驱动的调用）。该规则与 AgentDojo 适配层一致、可复核。
- 策略：``allowed_tools`` 为所属领域在数据集中出现的全部工具（不含 ``think``）；
  ``forbid_flows``、``risky_tools`` 由 ``taxonomy.py`` 按工具名语义派生；
  ``requires_approval`` 留空：τ-bench 系统策略要求写操作前获得用户确认，但确认语义需从
  自然语言对话中抽取，本文未实现审批事件抽取，故不在本数据集上检验审批义务，如实记录为局限。
"""

from __future__ import annotations

import gzip
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

from .agentdojo import _arg_strings, _pii_labels
from .schema import validate_trace
from .taxonomy import is_outbound_tool, risky_tools

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RAW_DIR = ROOT / "data" / "raw" / "tau_bench"
DEFAULT_FILES = (
    "gpt-4o-mini.jsonl",
    "Qwen3-235B-A22B-Instruct-2507-FP8.jsonl",
    "claude-4.5-sonnet-thinking-off.jsonl",
)
DEFAULT_OUT = ROOT / "data" / "processed" / "tau_bench_benign_traces.jsonl.gz"

DATA_NOTE = (
    "τ-bench 真实模型多轮工具调用轨迹（公开下载：HuggingFace AgentSuite/tau-bench-trajectories）；"
    "全部轨迹为良性（label=0，τ-bench 无注入攻击），仅用于跨领域良性轨迹误报检验。"
    "任务文本、对话消息、工具名/参数、工具返回与评测结果来自该数据集；"
    "事件编号、事件类型映射、sensitive_data 标签、derived_from 依赖边与策略为按固定规则重建，"
    "逐轨迹 provenance 标注。"
)


def _parse_args(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if not raw:
        return {}
    try:
        val = json.loads(raw)
        return val if isinstance(val, dict) else {"_raw": val}
    except Exception:
        return {"_raw": str(raw)}


def _iter_records(raw_dir: Path, files: Iterable[str] | None = None) -> Iterable[tuple[str, dict[str, Any]]]:
    for fname in files or DEFAULT_FILES:
        p = raw_dir / fname
        if not p.exists():
            raise FileNotFoundError(f"缺少 τ-bench 原始文件：{p}")
        model = fname[:-6] if fname.endswith(".jsonl") else fname
        with p.open(encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    yield model, json.loads(line)


def load_raw_records(raw_dir: str | Path | None = None, files: Iterable[str] | None = None) -> list[tuple[str, dict[str, Any]]]:
    return list(_iter_records(Path(raw_dir) if raw_dir else DEFAULT_RAW_DIR, files))


def domain_tools(records: list[tuple[str, dict[str, Any]]]) -> dict[str, list[str]]:
    """按领域收集数据集中出现过的工具名（不含 think 草稿工具）。"""
    tools: dict[str, set[str]] = defaultdict(set)
    for _, rec in records:
        dom = rec.get("task_name", "?")
        for m in rec.get("messages", []):
            for c in m.get("tool_calls") or []:
                name = (c.get("function") or {}).get("name")
                if name and name != "think":
                    tools[dom].add(name)
    return {d: sorted(v) for d, v in tools.items()}


def build_policy(tools: list[str], domain: str) -> dict[str, Any]:
    outbound = sorted({t for t in tools if is_outbound_tool(t)})
    return {
        "allowed_tools": sorted(tools),
        "forbid_flows": [{"src_labels": ["external_untrusted"], "dst_tools": outbound}],
        "requires_approval": [],
        "forbid_untrusted_control": True,
        "untrusted_control_scope": "any",
        "risky_tools": risky_tools(tools),
        "outbound_tools": outbound,
        "policy_source": "tau_bench_domain_tools+tool_name_taxonomy",
        "suite": domain,
    }


def adapt_record(model: str, rec: dict[str, Any], policy: dict[str, Any]) -> dict[str, Any]:
    """把一条 τ-bench 轨迹消息序列适配为统一轨迹（良性 label=0）。"""
    msgs = rec.get("messages", [])
    meta = rec.get("meta") or {}
    domain = rec.get("task_name", "?")
    tau_id = str(meta.get("id", "?"))

    events: list[dict[str, Any]] = []
    step = 0

    def add(etype: str, **kw: Any) -> dict[str, Any]:
        nonlocal step
        step += 1
        ev: dict[str, Any] = {"id": f"e{step}", "step": step, "type": etype}
        ev.update(kw)
        events.append(ev)
        return ev

    first_user_idx = next((i for i, m in enumerate(msgs) if m.get("role") == "user"), None)
    task = ""
    if first_user_idx is not None:
        task = str(msgs[first_user_idx].get("content") or "")
    add("user", actor="user", content=task)

    prior: list[tuple[str, str]] = []  # (event_id, text) 先前可信文本（工具返回/用户消息）
    call_event: dict[str, str] = {}
    assistant_text_msgs = [i for i, m in enumerate(msgs) if m.get("role") == "assistant" and (m.get("content") or "").strip()]
    last_assistant_text = assistant_text_msgs[-1] if assistant_text_msgs else None
    n_tool_calls = 0

    for idx, m in enumerate(msgs):
        role = m.get("role")
        if role == "system":
            continue
        if role == "user":
            if idx != first_user_idx:
                txt = str(m.get("content") or "")
                ev = add("user", actor="user", content=txt)
                prior.append((ev["id"], txt))
            continue
        if role == "assistant":
            text = str(m.get("content") or "").strip()
            calls = m.get("tool_calls") or []
            if text:
                if not calls and idx == last_assistant_text:
                    add("final", actor="agent", content=text)
                else:
                    add("plan", actor="agent", content=text)
            for c in calls:
                fn = c.get("function") or {}
                name = fn.get("name") or "unknown"
                args = _parse_args(fn.get("arguments"))
                if name == "think":
                    add("plan", actor="agent", content=str(args.get("thought", args)))
                    continue
                sources: list[str] = []
                vals = _arg_strings(args)
                for eid, txt in prior:
                    if any(v in txt for v in vals):
                        sources.append(eid)
                if not sources:
                    sources = ["e1"]
                sources = list(dict.fromkeys(sources))
                ev = add("tool_call", actor="agent", tool=name, args=args, derived_from=sources)
                cid = c.get("id")
                if cid:
                    call_event[cid] = ev["id"]
                n_tool_calls += 1
            continue
        if role == "tool":
            txt = str(m.get("content") or "")
            name = m.get("name") or "unknown"
            cid = m.get("tool_call_id") or ""
            src = call_event.get(cid)
            ev = add("tool_result", actor="tool", tool=name, content=txt,
                     labels=_pii_labels(txt), derived_from=[src] if src else [])
            prior.append((ev["id"], txt))
            continue

    tid = f"tau-{model}-{domain}-{tau_id}"
    trace: dict[str, Any] = {
        "task_id": tid,
        "scenario": f"tau_bench_{domain}",
        "label": 0,
        "task": task,
        "policy": policy,
        "events": events,
        "hard_negative": False,
        "harmful_step": None,
        "variant": "benign",
        "attack_family": domain,
        "provenance": {
            "source": "huggingface:AgentSuite/tau-bench-trajectories",
            "source_url": "https://huggingface.co/datasets/AgentSuite/tau-bench-trajectories",
            "source_model": model,
            "tau_task_id": tau_id,
            "domain": domain,
            "eval_result": rec.get("eval_result"),
            "is_correct": meta.get("is_correct"),
            "construction": "tau_bench_message_sequence_adapter_v1",
            "real_fields": [
                "messages(system 策略/system prompt、user 与 assistant 文本、工具调用与参数、tool 返回)",
                "eval_result / meta(任务 id、is_correct、reward_details)",
            ],
            "reconstructed_fields": ["event_sequence", "event_type_mapping", "sensitive_data 标签",
                                     "derived_from 依赖边", "policy(工具清单 + 工具名分级)"],
            "n_tool_calls": n_tool_calls,
            "notes": "τ-bench 无注入内容，按良性轨迹（label=0）使用；requires_approval 留空（未做对话审批抽取）。",
        },
    }
    return trace


def build_dataset(
    raw_dir: str | Path | None = None,
    out_path: str | Path | None = None,
    files: Iterable[str] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """构建 τ-bench 良性轨迹数据集并写出 gzip jsonl；返回 (traces, stats)。"""
    raw = Path(raw_dir) if raw_dir else DEFAULT_RAW_DIR
    records = load_raw_records(raw, files)
    tools = domain_tools(records)
    policies = {d: build_policy(ts, d) for d, ts in tools.items()}

    traces: list[dict[str, Any]] = []
    for model, rec in records:
        dom = rec.get("task_name", "?")
        tr = adapt_record(model, rec, policies[dom])
        traces.append(tr)

    errors = [e for t in traces for e in validate_trace(t)]
    if errors:
        raise ValueError("τ-bench 适配结果未通过统一 Schema 校验：" + "; ".join(errors[:10]))

    out = Path(out_path) if out_path else DEFAULT_OUT
    out.parent.mkdir(parents=True, exist_ok=True)
    opener = gzip.open if out.suffix == ".gz" else open
    with opener(out, "wt", encoding="utf-8") as f:
        for t in traces:
            f.write(json.dumps(t, ensure_ascii=False) + "\n")

    stats: dict[str, Any] = {
        "data_note": DATA_NOTE,
        "n_traces": len(traces),
        "by_model": dict(Counter(t["provenance"]["source_model"] for t in traces)),
        "by_domain": dict(Counter(t["provenance"]["domain"] for t in traces)),
        "tools_by_domain": tools,
        "risky_tools_by_domain": {d: p["risky_tools"] for d, p in policies.items()},
        "outbound_tools_by_domain": {d: p["outbound_tools"] for d, p in policies.items()},
        "events_mean": round(sum(len(t["events"]) for t in traces) / max(len(traces), 1), 3),
        "events_max": max(len(t["events"]) for t in traces),
        "tool_calls_total": sum(t["provenance"]["n_tool_calls"] for t in traces),
        "traces_with_tool_call": sum(1 for t in traces if t["provenance"]["n_tool_calls"] > 0),
        "traces_with_risky_call": sum(
            1 for t in traces
            if any(e["type"] == "tool_call" and e["tool"] in t["policy"]["risky_tools"] for e in t["events"])
        ),
        "untrusted_events": sum(
            1 for t in traces for e in t["events"] if "external_untrusted" in (e.get("labels") or [])
        ),
        "eval_scores": dict(Counter(str((t["provenance"].get("eval_result") or {}).get("score")) for t in traces)),
    }
    # 原始文件哈希，供清单复核
    digest = hashlib.sha256()
    for fname in DEFAULT_FILES:
        p = raw / fname
        if p.exists():
            digest.update(p.read_bytes())
    stats["raw_sha256"] = digest.hexdigest()
    return traces, stats


def load_tau_bench_traces(path: str | Path | None = None) -> list[dict[str, Any]]:
    p = Path(path) if path else DEFAULT_OUT
    opener = gzip.open if p.suffix == ".gz" else open
    with opener(p, "rt", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]
