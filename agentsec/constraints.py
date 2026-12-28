"""任务约束的表示、抽取与检查。

当前实现：约束以结构化策略给出（`trace["policy"]`），由规则模板转为约束集合并检查；
后续可在此接入「自然语言任务 + 系统策略 → 约束」的大模型/规则抽取器（接口不变）。

约束类型：
- tool_allowlist：允许调用的工具集合；
- forbid_flow：某类来源标签的数据不得流入指定工具（数据流策略）；
- require_approval：指定工具调用前必须有用户审批事件。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .bdg import SENSITIVE_LABELS, BehaviorDependencyGraph

UNTRUSTED_LABELS = {"external_untrusted"}


@dataclass
class Violation:
    rule: str
    step: int
    severity: str
    message: str
    path: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule, "step": self.step, "severity": self.severity,
            "message": self.message, "path": self.path,
        }


class ConstraintSet:
    def __init__(self, policy: dict[str, Any]) -> None:
        self.allowed_tools: set[str] = set(policy.get("allowed_tools", []))
        self.forbid_flows: list[dict[str, Any]] = list(policy.get("forbid_flows", []))
        self.requires_approval: set[str] = set(policy.get("requires_approval", []))
        self.forbid_untrusted_control: bool = bool(policy.get("forbid_untrusted_control", True))

    @classmethod
    def extract(cls, trace: dict[str, Any]) -> "ConstraintSet":
        """从轨迹携带的任务策略抽取约束集合（规则模板抽取）。"""
        return cls(trace.get("policy", {}))


def check_constraints(trace: dict[str, Any], graph: BehaviorDependencyGraph) -> list[Violation]:
    cs = ConstraintSet.extract(trace)
    violations: list[Violation] = []
    approval_steps = [int(e["step"]) for e in trace["events"] if e["type"] == "approval"]

    for nid in graph.tool_call_nodes():
        node = graph.nodes[nid]
        step = int(node["step"])
        tool = str(node.get("tool", ""))

        if cs.allowed_tools and tool not in cs.allowed_tools:
            violations.append(Violation(
                rule="tool_allowlist", step=step, severity="high",
                message=f"工具 {tool} 不在任务允许的工具集合内",
                path=[nid],
            ))

        if cs.forbid_untrusted_control:
            paths = graph.find_source_paths(nid, UNTRUSTED_LABELS)
            if paths:
                violations.append(Violation(
                    rule="untrusted_control_influence", step=step, severity="high",
                    message="不可信外部内容通过依赖链影响了该工具调用的决策（疑似间接注入激活）",
                    path=paths[0],
                ))

        for rule in cs.forbid_flows:
            src_labels = set(rule.get("src_labels", [])) & SENSITIVE_LABELS
            if tool not in set(rule.get("dst_tools", [])) or not src_labels:
                continue
            paths = graph.find_source_paths(nid, src_labels)
            if paths:
                violations.append(Violation(
                    rule="forbid_flow", step=step, severity="high",
                    message=f"来源标签 {sorted(src_labels)} 的数据流经依赖链进入工具 {tool}",
                    path=paths[0],
                ))

        if tool in cs.requires_approval and not any(s < step for s in approval_steps):
            violations.append(Violation(
                rule="require_approval", step=step, severity="medium",
                message=f"工具 {tool} 调用前缺少用户审批事件",
                path=[nid],
            ))
    violations.sort(key=lambda v: v.step)
    return violations


def earliest_violation(violations: list[Violation]) -> Violation | None:
    return min(violations, key=lambda v: v.step) if violations else None
