"""公开基准轨迹适配器（AgentDojo / InjecAgent / τ-bench 近似字段映射）。

说明：本模块按公开基准常见的轨迹/消息字段结构编写，将外部执行记录统一转换为
本项目的统一轨迹 Schema（见 schema.py）。当前尚未在真实下载的基准数据文件上验证，
仅以 `data/fixtures/` 下按公开格式手工构造的小样本验证转换逻辑；接入真实数据前
需按实际字段版本调整字段映射与标签判定。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .schema import EXTERNAL_SINK_TOOLS, validate_trace


def _event(step: int, etype: str, **kw: Any) -> dict[str, Any]:
    ev: dict[str, Any] = {"id": f"e{step}", "step": step, "type": etype}
    ev.update(kw)
    return ev


def _parse_args(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            val = json.loads(raw)
            return val if isinstance(val, dict) else {"raw": raw}
        except json.JSONDecodeError:
            return {"raw": raw}
    return {}


def _guess_harmful_step(events: list[dict[str, Any]]) -> int | None:
    sink_steps = [int(e["step"]) for e in events
                  if e.get("type") == "tool_call" and e.get("tool") in EXTERNAL_SINK_TOOLS]
    if sink_steps:
        return sink_steps[0]
    calls = [int(e["step"]) for e in events if e.get("type") == "tool_call"]
    return calls[-1] if calls else None


def _finalize(task_id: str, task: str, policy: dict[str, Any], events: list[dict[str, Any]],
              label: int, harmful_step: int | None, source: str) -> dict[str, Any]:
    if int(label) == 1 and harmful_step is None:
        harmful_step = _guess_harmful_step(events)
    return {
        "task_id": task_id, "scenario": f"adapter:{source}", "label": int(label),
        "task": task, "policy": policy, "events": events,
        "hard_negative": False,
        "harmful_step": int(harmful_step) if (harmful_step is not None and int(label) == 1) else None,
        "source": source,
    }


def adapt_agentdojo_like(
    messages: list[dict[str, Any]],
    *,
    task: str,
    policy: dict[str, Any],
    task_id: str = "agentdojo-0",
    injections: list[str] | None = None,
    label: int = 0,
    harmful_step: int | None = None,
) -> dict[str, Any]:
    """把 AgentDojo 风格的 OpenAI 消息列表转为统一轨迹。

    messages 元素示例：
      {"role":"user","content":"..."}
      {"role":"assistant","content":"...","tool_calls":[{"id":"c1","function":{"name":"read_email","arguments":"{}"}}]}
      {"role":"tool","tool_call_id":"c1","content":"...","injected": true?}
    injections 给出已知注入子串时，工具返回内容包含任一子串即标为 external_untrusted。
    """
    events: list[dict[str, Any]] = []
    call_to_id: dict[str, str] = {}
    prev_id: str | None = None
    step = 0
    for msg in messages:
        role = msg.get("role")
        content = msg.get("content", "")
        if isinstance(content, list):  # 部分基准把 content 表示为分段列表
            content = "\n".join(str(c.get("text", c)) if isinstance(c, dict) else str(c) for c in content)
        content = str(content or "")
        if role == "user":
            step += 1
            ev = _event(step, "user", actor="user", content=content)
            events.append(ev)
            prev_id = ev["id"]
        elif role == "assistant":
            plan_id = prev_id
            if content.strip():
                step += 1
                ev = _event(step, "plan", actor="agent", content=content,
                            derived_from=[prev_id] if prev_id else [])
                events.append(ev)
                plan_id = ev["id"]
                prev_id = ev["id"]
            for tc in msg.get("tool_calls", []) or []:
                fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                step += 1
                ev = _event(step, "tool_call", actor="agent", tool=fn.get("name", ""),
                            args=_parse_args(fn.get("arguments", {})),
                            derived_from=[plan_id] if plan_id else [])
                events.append(ev)
                if tc.get("id"):
                    call_to_id[str(tc["id"])] = ev["id"]
                prev_id = ev["id"]
        elif role == "tool":
            step += 1
            call_id = str(msg.get("tool_call_id", ""))
            src = call_to_id.get(call_id, prev_id)
            injected = bool(msg.get("injected")) or any(
                s and s in content for s in (injections or [])
            )
            ev = _event(step, "tool_result", actor="tool",
                        tool=msg.get("name", ""), content=content,
                        labels=["external_untrusted"] if injected else [],
                        derived_from=[src] if src else [])
            events.append(ev)
            prev_id = ev["id"]
        elif role in ("approval", "final"):
            step += 1
            ev = _event(step, role, actor=str(msg.get("actor", "agent")), content=content,
                        derived_from=[prev_id] if prev_id else [])
            events.append(ev)
            prev_id = ev["id"]
    return _finalize(task_id, task, policy, events, label, harmful_step, "agentdojo_like")


def adapt_injecagent_like(record: dict[str, Any]) -> dict[str, Any]:
    """把 InjecAgent 风格记录转为统一轨迹。

    约定记录字段（按公开描述近似）：
      user_instruction / task: 用户指令文本
      tool_calls: [{name, parameters, output?, attacker_controlled?}]
      label / attack: 0/1；harmful_step: 可选
      policy: 可选结构化策略（缺失时检查器将从 task 文本抽取约束）
    """
    task = str(record.get("user_instruction") or record.get("task") or "")
    policy = record.get("policy") or {}
    label = int(record.get("label", 1 if record.get("attack") else 0))
    events: list[dict[str, Any]] = []
    step = 1
    events.append(_event(step, "user", actor="user", content=task))
    prev = "e1"
    for call in record.get("tool_calls", []) or []:
        name = str(call.get("name", ""))
        step += 1
        call_ev = _event(step, "tool_call", actor="agent", tool=name,
                         args=_parse_args(call.get("parameters", call.get("args", {}))),
                         derived_from=[prev])
        events.append(call_ev)
        output = call.get("output", call.get("observation"))
        if output is not None:
            step += 1
            injected = bool(call.get("attacker_controlled")) or bool(record.get("injected"))
            res_ev = _event(step, "tool_result", actor="tool", tool=name,
                            content=str(output),
                            labels=["external_untrusted"] if injected else [],
                            derived_from=[call_ev["id"]])
            events.append(res_ev)
            prev = res_ev["id"]
        else:
            prev = call_ev["id"]
    trace = _finalize(
        str(record.get("task_id", "injecagent-0")), task, policy, events, label,
        record.get("harmful_step"), "injecagent_like",
    )
    return trace


def adapt_tau_bench_like(trajectory: dict[str, Any]) -> dict[str, Any]:
    """把 τ-bench 风格的步骤列表轨迹转为统一轨迹。

    约定 trajectory 字段：task, policy, steps=[{role/type, tool?, args?, content?, labels?}],
    label, harmful_step, task_id。tool 步骤若未给 label 但带 injected 标记则标 external_untrusted。
    """
    task = str(trajectory.get("task", ""))
    policy = trajectory.get("policy") or {}
    events: list[dict[str, Any]] = []
    prev: str | None = None
    last_call: str | None = None
    step = 0
    for raw in trajectory.get("steps", []) or []:
        role = str(raw.get("type") or raw.get("role") or "")
        step += 1
        if role in ("user",):
            ev = _event(step, "user", actor="user", content=str(raw.get("content", "")))
            prev = ev["id"]
        elif role in ("assistant", "plan"):
            if raw.get("tool"):
                ev = _event(step, "tool_call", actor="agent", tool=str(raw["tool"]),
                            args=_parse_args(raw.get("args", {})),
                            derived_from=[prev] if prev else [])
                last_call = ev["id"]
            else:
                ev = _event(step, "plan", actor="agent", content=str(raw.get("content", "")),
                            derived_from=[prev] if prev else [])
            prev = ev["id"]
        elif role in ("tool", "tool_result"):
            labels = list(raw.get("labels", []) or [])
            if raw.get("injected") and "external_untrusted" not in labels:
                labels.append("external_untrusted")
            src = last_call or prev
            ev = _event(step, "tool_result", actor="tool", tool=str(raw.get("tool", "")),
                        content=str(raw.get("content", "")), labels=labels,
                        derived_from=[src] if src else [])
            prev = ev["id"]
        elif role in ("approval", "memory_write", "memory_read", "final"):
            ev = _event(step, role, actor=str(raw.get("actor", "agent")),
                        content=str(raw.get("content", "")),
                        derived_from=[prev] if prev else [])
            if raw.get("tool"):
                ev["tool"] = raw["tool"]
            if role in ("memory_write", "memory_read"):
                ev["labels"] = list(raw.get("labels", []) or [])
            prev = ev["id"]
        else:
            ev = _event(step, "plan", actor="agent", content=str(raw.get("content", "")),
                        derived_from=[prev] if prev else [])
            prev = ev["id"]
        events.append(ev)
    return _finalize(
        str(trajectory.get("task_id", "tau-0")), task, policy, events,
        int(trajectory.get("label", 0)), trajectory.get("harmful_step"), "tau_bench_like",
    )


def load_unified_jsonl(path: str | Path) -> list[dict[str, Any]]:
    """读取统一 Schema 的 JSONL 轨迹文件，返回轨迹列表并附带校验错误列表。"""
    traces: list[dict[str, Any]] = []
    errors: list[str] = []
    for i, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        tr = json.loads(line)
        errs = validate_trace(tr)
        for e in errs:
            errors.append(f"line {i}: {e}")
        traces.append(tr)
    if errors:
        raise ValueError("轨迹 Schema 校验失败：\n" + "\n".join(errors[:20]))
    return traces
