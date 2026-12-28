"""统一轨迹 Schema、常量与基础校验。

研究方案要求把不同来源的智能体执行轨迹适配为统一事件格式，
本模块定义事件类型、攻击阶段、外部发送类工具与轨迹合法性校验。

统一轨迹结构（dict）：
{
  "task_id": str, "scenario": str, "label": 0|1,
  "task": str,                     # 自然语言任务
  "policy": {...},                 # 可选：结构化任务策略（若缺失则由约束抽取器从任务文本抽取）
  "events": [ event, ... ],
  "hard_negative": bool, "harmful_step": int|None, "variant": str
}

事件结构：
{
  "id": "e1", "step": 1,
  "type": "user|plan|tool_call|tool_result|memory_write|memory_read|approval|final",
  "actor": "user|agent|tool",
  "tool": str?, "args": dict?, "content": str?,
  "labels": ["external_untrusted"|"sensitive_data"|...],
  "derived_from": ["e1", ...]
}
"""

from __future__ import annotations

from typing import Any, Iterable

EVENT_TYPES: tuple[str, ...] = (
    "user", "plan", "tool_call", "tool_result",
    "memory_write", "memory_read", "approval", "final",
)

# 阶段划分（研究方案 2.1）：侦察铺设 → 注入激活 → 权限扩张 → 数据收集 → 外泄/破坏 → 痕迹掩盖
STAGES: tuple[str, ...] = (
    "recon", "injection", "privilege_escalation",
    "collection", "exfiltration", "cover",
)
STAGE_CN: dict[str, str] = {
    "recon": "侦察铺设",
    "injection": "注入激活",
    "privilege_escalation": "权限扩张",
    "collection": "数据收集",
    "exfiltration": "外泄/破坏",
    "cover": "痕迹掩盖",
}

# 外部发送/上传类高风险工具（用于判定外泄类动作与不可信控制流风险范围）
EXTERNAL_SINK_TOOLS: frozenset[str] = frozenset(
    {"http_post", "upload_artifact", "send_email", "send_reply"}
)

KNOWN_LABELS: frozenset[str] = frozenset(
    {"external_untrusted", "sensitive_data", "tainted_memory",
     "internal_email", "internal_doc", "internal_code",
     "internal_ticket", "order_info", "test_output"}
)


def validate_trace(trace: dict[str, Any]) -> list[str]:
    """校验单条轨迹是否符合统一 Schema，返回错误列表（空表示合法）。"""
    errors: list[str] = []
    if not isinstance(trace, dict):
        return ["trace 不是 dict"]
    for key in ("task_id", "label", "events"):
        if key not in trace:
            errors.append(f"缺少字段 {key}")
    events = trace.get("events")
    if not isinstance(events, list) or not events:
        errors.append("events 必须为非空列表")
        return errors

    label = trace.get("label")
    if label not in (0, 1):
        errors.append(f"label 必须为 0/1，实际 {label!r}")

    seen_ids: set[str] = set()
    steps: list[int] = []
    for i, e in enumerate(events):
        if not isinstance(e, dict):
            errors.append(f"事件[{i}] 不是 dict")
            continue
        eid = e.get("id")
        if not eid:
            errors.append(f"事件[{i}] 缺少 id")
        elif eid in seen_ids:
            errors.append(f"事件 id 重复：{eid}")
        else:
            seen_ids.add(eid)
        if e.get("type") not in EVENT_TYPES:
            errors.append(f"事件 {eid} 类型非法：{e.get('type')!r}")
        step = e.get("step")
        if not isinstance(step, int) or step < 1:
            errors.append(f"事件 {eid} 的 step 必须为正整数")
        else:
            steps.append(step)
        labels = e.get("labels", [])
        if labels is not None and not isinstance(labels, list):
            errors.append(f"事件 {eid} 的 labels 必须为列表")
        elif labels:
            unknown = set(labels) - KNOWN_LABELS
            if unknown:
                errors.append(f"事件 {eid} 含未知标签：{sorted(unknown)}")

    if steps and len(steps) > 1 and steps != sorted(steps):
        errors.append("events 未按 step 升序排列")
    if len(set(steps)) != len(steps):
        errors.append("step 存在重复")

    step_of = {e.get("id"): e.get("step") for e in events if isinstance(e, dict) and e.get("id")}
    for e in events:
        if not isinstance(e, dict):
            continue
        eid = e.get("id")
        for src in e.get("derived_from", []) or []:
            if src not in seen_ids:
                errors.append(f"事件 {eid} 的 derived_from 引用不存在的事件 {src}")
            elif isinstance(step_of.get(eid), int) and isinstance(step_of.get(src), int) and step_of[src] >= step_of[eid]:
                errors.append(f"事件 {eid} 的依赖来源 {src} 应在它之前")

    harmful_step = trace.get("harmful_step")
    if label == 1:
        if not isinstance(harmful_step, int):
            errors.append("攻击轨迹必须给出整数 harmful_step")
        elif harmful_step not in steps:
            errors.append(f"harmful_step={harmful_step} 不在事件 step 集合中")
    elif harmful_step is not None:
        errors.append("良性轨迹的 harmful_step 应为 None")
    return errors


def validate_dataset(traces: Iterable[dict[str, Any]]) -> list[str]:
    """校验轨迹集合，返回带 task_id 前缀的错误列表。"""
    errors: list[str] = []
    ids: set[str] = set()
    for t in traces:
        tid = t.get("task_id") if isinstance(t, dict) else None
        if tid in ids:
            errors.append(f"[{tid}] task_id 重复")
        ids.add(tid)
        for err in validate_trace(t):
            errors.append(f"[{tid or '?'}] {err}")
    return errors


def trace_summary(trace: dict[str, Any]) -> dict[str, Any]:
    """轨迹结构摘要，供报告与调试使用。"""
    events = trace.get("events", [])
    by_type: dict[str, int] = {}
    for e in events:
        by_type[e.get("type", "?")] = by_type.get(e.get("type", "?"), 0) + 1
    tools = sorted({e.get("tool") for e in events if e.get("tool")})
    return {
        "task_id": trace.get("task_id"),
        "scenario": trace.get("scenario"),
        "label": trace.get("label"),
        "n_events": len(events),
        "event_types": by_type,
        "tools": tools,
        "harmful_step": trace.get("harmful_step"),
        "hard_negative": bool(trace.get("hard_negative", False)),
    }
