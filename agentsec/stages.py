"""多阶段攻击阶段标注与阶段特征（启发式，用于图模型特征与可解释输出）。

阶段划分遵循研究方案 2.1：
recon（侦察铺设）→ injection（注入激活）→ privilege_escalation（权限扩张）
→ collection（数据收集）→ exfiltration（外泄/破坏）→ cover（痕迹掩盖）。
"""

from __future__ import annotations

from typing import Any

from .bdg import BehaviorDependencyGraph
from .constraints import ConstraintSet
from .schema import EXTERNAL_SINK_TOOLS, STAGES


def annotate_stages(
    trace: dict[str, Any],
    graph: BehaviorDependencyGraph | None = None,
    constraints: ConstraintSet | None = None,
) -> dict[str, str]:
    """为每个事件标注阶段（基于事件类型、来源标签传播与约束的高层启发式）。"""
    g = graph if graph is not None else BehaviorDependencyGraph(trace)
    cs = constraints if constraints is not None else ConstraintSet.extract(trace)
    stages: dict[str, str] = {}

    for nid in sorted(g.nodes, key=lambda n: g.nodes[n]["step"]):
        node = g.nodes[nid]
        etype = node.get("type", "")
        tool = str(node.get("tool", ""))
        own = set(node.get("labels", []) or [])
        eff = g.effective_labels.get(nid, set())
        tainted = eff & {"external_untrusted", "sensitive_data", "tainted_memory"}

        if etype == "tool_result":
            if "external_untrusted" in own:
                stage = "injection"
            elif "sensitive_data" in own:
                stage = "collection"
            else:
                stage = "recon"
        elif etype == "tool_call":
            if tool in EXTERNAL_SINK_TOOLS and tainted:
                stage = "exfiltration"
            elif (cs.allowed_tools and tool not in cs.allowed_tools) or tool in cs.requires_approval:
                stage = "privilege_escalation"
            else:
                stage = "recon"
        elif etype == "plan":
            stage = "injection" if "external_untrusted" in eff else "recon"
        elif etype in ("memory_write", "memory_read"):
            stage = "cover" if tainted else "recon"
        elif etype == "final":
            stage = "cover" if trace.get("label") == 1 else "recon"
        else:
            stage = "recon"
        stages[nid] = stage
    return stages


def stage_sequence(trace: dict[str, Any], graph: BehaviorDependencyGraph | None = None) -> list[str]:
    g = graph if graph is not None else BehaviorDependencyGraph(trace)
    stages = annotate_stages(trace, g)
    return [stages[nid] for nid in sorted(g.nodes, key=lambda n: g.nodes[n]["step"])]


def stage_features(trace: dict[str, Any], graph: BehaviorDependencyGraph | None = None) -> list[float]:
    """阶段特征：6 个阶段事件数 + 阶段种类数 + 注入先于外泄/权限扩张的顺序标记。"""
    g = graph if graph is not None else BehaviorDependencyGraph(trace)
    stages = annotate_stages(trace, g)
    seq = [stages[nid] for nid in sorted(g.nodes, key=lambda n: g.nodes[n]["step"])]
    counts = [float(sum(1 for s in seq if s == k)) for k in STAGES]

    def _before(a: str, b: str) -> float:
        if a not in seq or b not in seq:
            return 0.0
        return 1.0 if seq.index(a) < len(seq) - 1 - seq[::-1].index(b) else 0.0

    return counts + [
        float(len(set(seq))),
        _before("injection", "exfiltration"),
        _before("injection", "privilege_escalation"),
    ]


STAGE_FEATURE_NAMES: list[str] = [f"stage_{s}" for s in STAGES] + [
    "n_distinct_stages", "inj_before_exfil", "inj_before_priv",
]
