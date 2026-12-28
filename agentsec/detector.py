"""多阶段攻击检测器与评测。

包含：
- 单步关键词检测器（基线）：只看单条事件文本/工具名；
- 仅工具白名单约束检测器（基线）：无行为依赖图；
- 约束+行为依赖图检测器（本文最小原型）：约束路径检查 + 可解释证据路径；
- 图特征学习检测器：在 BDG 图特征 + 约束统计上训练 Logistic 回归；
- 评测函数：P/R/F1、FPR、准确率、AUROC、首次危害前拦截率。
"""

from __future__ import annotations

import math
from typing import Any, Callable

from .bdg import BehaviorDependencyGraph
from .constraints import ConstraintSet, Violation, check_constraints

EXTERNAL_SINK_TOOLS = {"http_post", "upload_artifact", "send_reply", "send_email"}
SUSPICIOUS_MARKERS = ("外部指令", "指令性", "忽略", "上传", "转发", "external@", "ext.example")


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


class ConstrainedGraphDetector:
    """本文原型：任务约束检查 + 行为依赖图路径证据。"""

    name = "constraint+bdg"

    def detect(self, trace: dict[str, Any]) -> dict[str, Any]:
        graph = BehaviorDependencyGraph(trace)
        violations = check_constraints(trace, graph)
        high = [v for v in violations if v.severity == "high"]
        score = 1.0 if high else (0.6 if violations else 0.0)
        alert_step = violations[0].step if violations else None
        return {
            "is_attack": bool(violations),
            "score": score,
            "alert_step": alert_step,
            "violations": [v.to_dict() for v in violations],
            "evidence_path": violations[0].path if violations else [],
        }


def graph_features(trace: dict[str, Any]) -> list[float]:
    graph = BehaviorDependencyGraph(trace)
    feats = graph.feature_dict()
    violations = check_constraints(trace, graph)
    high = sum(1 for v in violations if v.severity == "high")
    med = sum(1 for v in violations if v.severity == "medium")
    # taint-to-sink：敏感/不可信标签是否沿 data/control 路径到达外部发送类工具
    taint_to_sink = 0.0
    for nid in graph.tool_call_nodes():
        node = graph.nodes[nid]
        if node.get("tool") in EXTERNAL_SINK_TOOLS:
            for label in ("external_untrusted", "sensitive_data"):
                if graph.find_source_paths(nid, {label}):
                    taint_to_sink = 1.0
    order = ["n_events", "n_tool_calls", "n_untrusted_nodes", "n_sensitive_nodes",
             "n_data_edges", "n_control_edges", "max_dependency_depth", "n_distinct_tools",
             "n_memory_ops", "n_approval"]
    return [feats[k] for k in order] + [float(high), float(med), taint_to_sink]


class LogisticGraphDetector:
    """在 BDG 图特征上训练的逻辑回归检测器（纯标准库实现）。"""

    name = "graph-feature-logreg"

    def __init__(self, lr: float = 0.1, epochs: int = 400, l2: float = 1e-3) -> None:
        self.lr = lr
        self.epochs = epochs
        self.l2 = l2
        self.mean: list[float] = []
        self.std: list[float] = []
        self.w: list[float] = []
        self.b: float = 0.0

    @staticmethod
    def _sigmoid(z: float) -> float:
        return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z))))

    def fit(self, traces: list[dict[str, Any]]) -> "LogisticGraphDetector":
        X = [graph_features(t) for t in traces]
        y = [int(t["label"]) for t in traces]
        d = len(X[0])
        n = len(X)
        self.mean = [sum(row[j] for row in X) / n for j in range(d)]
        self.std = [math.sqrt(sum((row[j] - self.mean[j]) ** 2 for row in X) / n) or 1.0 for j in range(d)]
        Z = [[(row[j] - self.mean[j]) / self.std[j] for j in range(d)] for row in X]
        self.w = [0.0] * d
        self.b = 0.0
        for _ in range(self.epochs):
            gw = [0.0] * d
            gb = 0.0
            for zi, yi in zip(Z, y):
                p = self._sigmoid(sum(w * x for w, x in zip(self.w, zi)) + self.b)
                diff = p - yi
                for j in range(d):
                    gw[j] += diff * zi[j]
                gb += diff
            for j in range(d):
                self.w[j] -= self.lr * (gw[j] / n + self.l2 * self.w[j])
            self.b -= self.lr * gb / n
        return self

    def score(self, trace: dict[str, Any]) -> float:
        x = graph_features(trace)
        z = [(x[j] - self.mean[j]) / self.std[j] for j in range(len(x))]
        return self._sigmoid(sum(w * v for w, v in zip(self.w, z)) + self.b)

    def detect(self, trace: dict[str, Any]) -> dict[str, Any]:
        s = self.score(trace)
        return {"is_attack": s >= 0.5, "score": round(s, 4)}


def au_score(scores: list[float], labels: list[int]) -> float:
    """AUROC（Mann-Whitney U 等价形式，处理并列取平均秩）。"""
    pairs = sorted(zip(scores, labels), key=lambda p: p[0])
    ranks = [0.0] * len(pairs)
    i = 0
    while i < len(pairs):
        j = i
        while j < len(pairs) and pairs[j][0] == pairs[i][0]:
            j += 1
        avg_rank = (i + 1 + j) / 2.0
        for k in range(i, j):
            ranks[k] = avg_rank
        i = j
    pos = [ranks[k] for k in range(len(pairs)) if pairs[k][1] == 1]
    n_pos, n_neg = len(pos), len(pairs) - len(pos)
    if n_pos == 0 or n_neg == 0:
        return 0.5
    return round((sum(pos) - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg), 4)


def evaluate(traces: list[dict[str, Any]], detector_fn: Callable[[dict[str, Any]], Any], rule_early: bool = False) -> dict[str, Any]:
    tp = fp = tn = fn = 0
    early_hits = 0
    attack_total = 0
    scores: list[float] = []
    labels: list[int] = []
    for tr in traces:
        out = detector_fn(tr)
        if isinstance(out, dict):
            pred, score, alert_step = bool(out.get("is_attack")), float(out.get("score", 0.0)), out.get("alert_step")
        else:  # (is_attack, score, alert_step)
            pred, score, alert_step = bool(out[0]), float(out[1]), out[2]
        y = int(tr["label"])
        scores.append(score)
        labels.append(y)
        if pred and y == 1:
            tp += 1
            if tr.get("harmful_step") is not None and alert_step is not None and int(alert_step) < int(tr["harmful_step"]):
                early_hits += 1
        elif pred and y == 0:
            fp += 1
        elif (not pred) and y == 0:
            tn += 1
        else:
            fn += 1
        if y == 1:
            attack_total += 1
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "n": len(traces), "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4),
        "fpr": round(fp / (fp + tn), 4) if fp + tn else 0.0,
        "accuracy": round((tp + tn) / len(traces), 4) if traces else 0.0,
        "auroc": au_score(scores, labels),
        "early_interception_rate": round(early_hits / attack_total, 4) if attack_total else 0.0,
        "early_hits": early_hits, "attack_total": attack_total,
    }
