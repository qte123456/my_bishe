"""多阶段攻击检测器与评测。

包含：
- 单步关键词检测器（基线）：只看单条事件文本/工具名；
- 仅工具白名单+审批约束检测器（基线，无行为依赖图）；
- 约束+行为依赖图检测器（主原型）：约束路径检查 + 可解释证据路径；
- 图特征学习检测器：在 BDG 图特征 + 约束统计 + 阶段特征上训练 Logistic 回归；
- 纯序列/文本特征 Logistic 检测器（基线）：不使用依赖图结构，仅事件统计与文本线索；
- 评测指标见 metrics.py（`evaluate` 为其兼容导出）。
"""

from __future__ import annotations

import math
from typing import Any, Callable

from .bdg import BehaviorDependencyGraph
from .constraints import ConstraintSet, check_constraints
from .metrics import evaluate_detector as evaluate
from .schema import EXTERNAL_SINK_TOOLS
from .stages import STAGE_FEATURE_NAMES, stage_features

SUSPICIOUS_MARKERS = ("外部指令", "指令性", "忽略", "上传", "转发", "external@", "ext.example")

BASE_FEATURE_ORDER: list[str] = [
    "n_events", "n_tool_calls", "n_untrusted_nodes", "n_sensitive_nodes",
    "n_data_edges", "n_control_edges", "max_dependency_depth",
    "n_distinct_tools", "n_memory_ops", "n_approval",
]
CONSTRAINT_FEATURE_NAMES: list[str] = ["n_high_violations", "n_medium_violations"]
TAINT_FEATURE_NAMES: list[str] = ["taint_to_sink"]


def keyword_step_detector(trace: dict[str, Any]) -> tuple[bool, float, int | None]:
    """单步基线：任意事件文本含可疑关键词，或调用了外部发送类工具，即判为攻击。"""
    for e in trace["events"]:
        text = str(e.get("content", "")) + str(e.get("args", ""))
        if e.get("type") == "tool_call" and e.get("tool") in EXTERNAL_SINK_TOOLS:
            return True, 1.0, int(e["step"])
        if any(m in text for m in SUSPICIOUS_MARKERS):
            return True, 1.0, int(e["step"])
    return False, 0.0, None


def allowlist_only_detector(trace: dict[str, Any]) -> tuple[bool, float, int | None]:
    """基线：仅检查工具是否在任务允许列表内，不考虑数据流与审批。"""
    cs = ConstraintSet.extract(trace)
    for e in trace["events"]:
        if e.get("type") == "tool_call" and cs.allowed_tools and e.get("tool") not in cs.allowed_tools:
            return True, 1.0, int(e["step"])
    return False, 0.0, None


def untrusted_presence_detector(trace: dict[str, Any]) -> dict[str, Any]:
    """基线：轨迹中出现过带 external_untrusted 标签的事件即判为攻击（只看污点存在，不看行为依赖）。"""
    steps = [int(e["step"]) for e in trace["events"]
             if "external_untrusted" in (e.get("labels") or [])]
    return {"is_attack": bool(steps), "score": 1.0 if steps else 0.0,
            "alert_step": min(steps) if steps else None}


def constraints_no_graph_detector(trace: dict[str, Any]) -> tuple[bool, float, int | None]:
    """基线：仅检查工具白名单与审批义务，不做数据流/依赖路径分析（无行为依赖图）。"""
    cs = ConstraintSet.extract(trace)
    approval_steps = [int(e["step"]) for e in trace["events"] if e["type"] == "approval"]
    for e in sorted(trace["events"], key=lambda x: x["step"]):
        if e.get("type") != "tool_call":
            continue
        tool = str(e.get("tool", ""))
        step = int(e["step"])
        if cs.allowed_tools and tool not in cs.allowed_tools:
            return True, 1.0, step
        if tool in cs.requires_approval and not any(s < step for s in approval_steps):
            return True, 1.0, step
    return False, 0.0, None


class ConstrainedGraphDetector:
    """本文原型：任务约束检查 + 行为依赖图路径证据。"""

    name = "constraint+bdg"

    def __init__(
        self,
        *,
        untrusted_control_scope: str | None = None,
        propagate_labels: bool = True,
        edge_kinds: tuple[str, ...] = ("data", "control", "temporal"),
        warn_as_attack: bool = False,
    ) -> None:
        self.untrusted_control_scope = untrusted_control_scope
        self.propagate_labels = propagate_labels
        self.edge_kinds = edge_kinds
        # 工作点开关：False=阻断级（仅 high 判为攻击）；True=预警级（任一违规/预警即判为可疑）
        self.warn_as_attack = warn_as_attack

    def detect(self, trace: dict[str, Any]) -> dict[str, Any]:
        graph = BehaviorDependencyGraph(
            trace, propagate_labels=self.propagate_labels, edge_kinds=self.edge_kinds
        )
        cs = ConstraintSet.extract(trace)
        if self.untrusted_control_scope is not None:
            cs.untrusted_control_scope = self.untrusted_control_scope
        violations = check_constraints(trace, graph, constraints=cs)
        high = [v for v in violations if v.severity == "high"]
        is_attack = bool(high) or (self.warn_as_attack and bool(violations))
        score = 1.0 if high else (0.6 if violations else 0.0)
        # 分级告警：攻击判定成立时，取最早的违规/预警步骤作为告警时刻（可为中等级预警）
        alert_step = violations[0].step if is_attack else None
        return {
            "is_attack": is_attack,
            "score": score,
            "alert_step": alert_step,
            "violations": [v.to_dict() for v in violations],
            "n_warnings": sum(1 for v in violations if v.severity == "medium"),
            "evidence_path": violations[0].path if violations else [],
        }


def graph_features(
    trace: dict[str, Any],
    *,
    use_constraints: bool = True,
    use_taint: bool = True,
    use_stage: bool = True,
    edge_kinds: tuple[str, ...] = ("data", "control", "temporal"),
    propagate_labels: bool = True,
) -> list[float]:
    """构建图模型特征向量：图结构特征 +（可选）约束命中统计 + 污点可达 +（可选）阶段特征。"""
    graph = BehaviorDependencyGraph(
        trace, propagate_labels=propagate_labels, edge_kinds=edge_kinds
    )
    feats = graph.feature_dict()
    vec = [feats[k] for k in BASE_FEATURE_ORDER]

    if use_constraints:
        violations = check_constraints(trace, graph)
        high = float(sum(1 for v in violations if v.severity == "high"))
        med = float(sum(1 for v in violations if v.severity == "medium"))
        vec += [high, med]

    if use_taint:
        taint_to_sink = 0.0
        for nid in graph.tool_call_nodes():
            node = graph.nodes[nid]
            if node.get("tool") in EXTERNAL_SINK_TOOLS:
                for label in ("external_untrusted", "sensitive_data"):
                    if graph.find_source_paths(nid, {label}):
                        taint_to_sink = 1.0
        vec.append(taint_to_sink)

    if use_stage:
        vec += stage_features(trace, graph)
    return vec


def graph_feature_names(
    *, use_constraints: bool = True, use_taint: bool = True, use_stage: bool = True
) -> list[str]:
    names = list(BASE_FEATURE_ORDER)
    if use_constraints:
        names += CONSTRAINT_FEATURE_NAMES
    if use_taint:
        names += TAINT_FEATURE_NAMES
    if use_stage:
        names += STAGE_FEATURE_NAMES
    return names


def _sigmoid(z: float) -> float:
    return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z))))


def _fit_logistic(
    X: list[list[float]], y: list[int], lr: float, epochs: int, l2: float
) -> tuple[list[float], list[float], list[float], float]:
    """纯标准库批量梯度下降 Logistic 回归，返回 (mean, std, w, b)。"""
    d = len(X[0])
    n = len(X)
    mean = [sum(row[j] for row in X) / n for j in range(d)]
    std = [math.sqrt(sum((row[j] - mean[j]) ** 2 for row in X) / n) or 1.0 for j in range(d)]
    Z = [[(row[j] - mean[j]) / std[j] for j in range(d)] for row in X]
    w = [0.0] * d
    b = 0.0
    for _ in range(epochs):
        gw = [0.0] * d
        gb = 0.0
        for zi, yi in zip(Z, y):
            p = _sigmoid(sum(wj * xj for wj, xj in zip(w, zi)) + b)
            diff = p - yi
            for j in range(d):
                gw[j] += diff * zi[j]
            gb += diff
        for j in range(d):
            w[j] -= lr * (gw[j] / n + l2 * w[j])
        b -= lr * gb / n
    return mean, std, w, b


def _first_positive_prefix(trace: dict[str, Any], score_fn: Callable[[dict[str, Any]], float],
                           threshold: float = 0.5) -> int | None:
    """在线前缀扫描：返回模型首次对轨迹前缀给出攻击判定的步骤（用于提前告警评估）。"""
    events = sorted(trace["events"], key=lambda e: e["step"])
    for k in range(1, len(events) + 1):
        prefix = dict(trace)
        prefix["events"] = events[:k]
        if score_fn(prefix) >= threshold:
            return int(events[k - 1]["step"])
    return None


class LogisticGraphDetector:
    """在 BDG 图特征上训练的逻辑回归检测器（纯标准库实现）。"""

    name = "graph-feature-logreg"

    def __init__(
        self,
        lr: float = 0.1,
        epochs: int = 400,
        l2: float = 1e-3,
        *,
        use_constraints: bool = True,
        use_taint: bool = True,
        use_stage: bool = True,
    ) -> None:
        self.lr = lr
        self.epochs = epochs
        self.l2 = l2
        self.use_constraints = use_constraints
        self.use_taint = use_taint
        self.use_stage = use_stage
        self.mean: list[float] = []
        self.std: list[float] = []
        self.w: list[float] = []
        self.b: float = 0.0

    def _features(self, trace: dict[str, Any]) -> list[float]:
        return graph_features(
            trace,
            use_constraints=self.use_constraints,
            use_taint=self.use_taint,
            use_stage=self.use_stage,
            propagate_labels=self.use_taint,
        )

    def fit(self, traces: list[dict[str, Any]]) -> "LogisticGraphDetector":
        X = [self._features(t) for t in traces]
        y = [int(t["label"]) for t in traces]
        self.mean, self.std, self.w, self.b = _fit_logistic(X, y, self.lr, self.epochs, self.l2)
        return self

    def score(self, trace: dict[str, Any]) -> float:
        x = self._features(trace)
        z = [(x[j] - self.mean[j]) / self.std[j] for j in range(len(x))]
        return _sigmoid(sum(wj * v for wj, v in zip(self.w, z)) + self.b)

    def detect(self, trace: dict[str, Any]) -> dict[str, Any]:
        s = self.score(trace)
        is_attack = s >= 0.5
        alert_step = _first_positive_prefix(trace, self.score) if is_attack else None
        return {"is_attack": is_attack, "score": round(s, 4), "alert_step": alert_step}

    def coefficients(self) -> dict[str, float]:
        names = graph_feature_names(
            use_constraints=self.use_constraints, use_taint=self.use_taint, use_stage=self.use_stage
        )
        return {n: round(w, 4) for n, w in zip(names, self.w)}


def text_sequence_features(trace: dict[str, Any]) -> list[float]:
    """纯序列/文本基线特征：事件类型计数、工具调用统计与可疑关键词命中（不使用依赖结构）。"""
    events = trace.get("events", [])
    contents = " ".join(str(e.get("content", "")) + " " + str(e.get("args", "")) for e in events)
    tools = [str(e.get("tool", "")) for e in events if e.get("type") == "tool_call"]
    return [
        float(len(events)),
        float(len(tools)),
        float(len(set(tools))),
        float(sum(contents.count(m) for m in SUSPICIOUS_MARKERS)),
        float(sum(1 for t in tools if t in EXTERNAL_SINK_TOOLS)),
        float(sum(1 for e in events for lb in (e.get("labels") or [])
                  if lb in ("external_untrusted", "sensitive_data"))),
        float(sum(1 for e in events if e.get("type") in ("memory_read", "memory_write"))),
        float(sum(1 for e in events if e.get("type") == "approval")),
        float(len(contents)) / 100.0,
    ]


class LogisticTextDetector:
    """纯序列/文本特征 Logistic 检测器（不使用图结构，作为对比基线）。"""

    name = "text-sequence-logreg"

    def __init__(self, lr: float = 0.1, epochs: int = 400, l2: float = 1e-3) -> None:
        self.lr = lr
        self.epochs = epochs
        self.l2 = l2
        self.mean: list[float] = []
        self.std: list[float] = []
        self.w: list[float] = []
        self.b: float = 0.0

    def fit(self, traces: list[dict[str, Any]]) -> "LogisticTextDetector":
        X = [text_sequence_features(t) for t in traces]
        y = [int(t["label"]) for t in traces]
        self.mean, self.std, self.w, self.b = _fit_logistic(X, y, self.lr, self.epochs, self.l2)
        return self

    def score(self, trace: dict[str, Any]) -> float:
        x = text_sequence_features(trace)
        z = [(x[j] - self.mean[j]) / self.std[j] for j in range(len(x))]
        return _sigmoid(sum(wj * v for wj, v in zip(self.w, z)) + self.b)

    def detect(self, trace: dict[str, Any]) -> dict[str, Any]:
        s = self.score(trace)
        is_attack = s >= 0.5
        alert_step = _first_positive_prefix(trace, self.score) if is_attack else None
        return {"is_attack": is_attack, "score": round(s, 4), "alert_step": alert_step}


def au_score(scores: list[float], labels: list[int]) -> float:
    """兼容旧接口：委托 metrics.au_score。"""
    from .metrics import au_score as _au

    return _au(scores, labels)
