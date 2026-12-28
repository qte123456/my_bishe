"""行为依赖图（Behavior Dependency Graph, BDG）构建、增量更新与查询。

节点 = 轨迹事件；边：
- data：数据依赖（derived_from 显式给出；真实轨迹由适配器按参数/字段溯源生成）
- control：计划/指令 → 工具调用（若 derived_from 指向 plan/user 则记为 control）
- temporal：相邻事件时序边（弱依赖，供图特征使用）

标签沿 data/control 边传播（污点/来源传播）：下游节点继承祖先的来源标签。
为支持消融实验，构图时可关闭标签传播（propagate_labels=False）或限定边类型（edge_kinds）。
"""

from __future__ import annotations

from collections import deque
from typing import Any, Iterable

SENSITIVE_LABELS = {"external_untrusted", "sensitive_data", "tainted_memory"}
SOURCE_LABELS = SENSITIVE_LABELS | {
    "internal_email", "internal_doc", "internal_code",
    "internal_ticket", "order_info", "test_output",
}
DATA_EDGE_SOURCE_TYPES = ("tool_result", "memory_read", "memory_write", "tool_call")
DATA_CONTROL_KINDS = ("data", "control")


def _edge_kind(src_node: dict[str, Any]) -> str:
    return "data" if src_node.get("type") in DATA_EDGE_SOURCE_TYPES else "control"


class BehaviorDependencyGraph:
    def __init__(
        self,
        trace: dict[str, Any],
        *,
        propagate_labels: bool = True,
        edge_kinds: tuple[str, ...] = ("data", "control", "temporal"),
    ) -> None:
        self.trace = trace
        self.propagate_labels = propagate_labels
        self.edge_kinds = tuple(edge_kinds)
        self.nodes: dict[str, dict[str, Any]] = {e["id"]: dict(e) for e in trace["events"]}
        self.edges: dict[tuple[str, str], str] = {}
        self._build()
        if propagate_labels:
            self.effective_labels = self._propagate_labels()
        else:
            self.effective_labels = {
                nid: set(node.get("labels", []) or []) for nid, node in self.nodes.items()
            }

    # ---------- 构图 ----------
    def _build(self) -> None:
        evs = sorted(self.trace["events"], key=lambda e: e["step"])
        allowed = set(self.edge_kinds)
        for e in evs:
            for src in e.get("derived_from", []) or []:
                if src in self.nodes:
                    kind = _edge_kind(self.nodes[src])
                    if kind in allowed:
                        self.edges[(src, e["id"])] = kind
        if "temporal" in allowed:
            for a, b in zip(evs, evs[1:]):
                self.edges.setdefault((a["id"], b["id"]), "temporal")

    def _propagate_labels(self) -> dict[str, set[str]]:
        labels: dict[str, set[str]] = {
            nid: set(node.get("labels", []) or []) for nid, node in self.nodes.items()
        }
        order = sorted(self.nodes, key=lambda n: self.nodes[n]["step"])
        for nid in order:
            for (src, dst), kind in self.edges.items():
                if dst == nid and kind in DATA_CONTROL_KINDS:
                    labels[dst] |= labels[src]
        return labels

    # ---------- 查询 ----------
    def parents(self, nid: str, kind: str | None = None) -> list[str]:
        return [s for (s, d), k in self.edges.items() if d == nid and (kind is None or k == kind)]

    def ancestors(self, nid: str, kinds: tuple[str, ...] = DATA_CONTROL_KINDS) -> set[str]:
        seen: set[str] = set()
        q: deque[str] = deque()
        for p, kind in ((s, k) for (s, d), k in self.edges.items() if d == nid):
            if kind in kinds and p not in seen:
                seen.add(p)
                q.append(p)
        while q:
            cur = q.popleft()
            for p, kind in ((s, k) for (s, d), k in self.edges.items() if d == cur):
                if kind in kinds and p not in seen:
                    seen.add(p)
                    q.append(p)
        return seen

    def find_source_paths(self, dst_nid: str, src_labels: set[str]) -> list[list[str]]:
        """返回从带指定来源标签的节点到 dst 的最短 data/control 路径（用于证据输出）。"""
        prev: dict[str, str] = {}
        q: deque[str] = deque([dst_nid])
        visited = {dst_nid}
        while q:
            cur = q.popleft()
            for p, kind in ((s, k) for (s, d), k in self.edges.items() if d == cur):
                if kind not in DATA_CONTROL_KINDS or p in visited:
                    continue
                visited.add(p)
                prev[p] = cur
                q.append(p)
        paths: list[list[str]] = []
        for nid in visited:
            if nid == dst_nid:
                continue
            own = set(self.nodes[nid].get("labels", []) or [])
            if own & src_labels:
                path = [nid]
                cur = nid
                while cur != dst_nid:
                    cur = prev[cur]
                    path.append(cur)
                paths.append(path)
        paths.sort(key=len)
        return paths

    def nodes_with_tool(self, tool: str, etype: str = "tool_call") -> list[str]:
        return [nid for nid, n in self.nodes.items() if n.get("type") == etype and n.get("tool") == tool]

    def tool_call_nodes(self) -> list[str]:
        return sorted([nid for nid, n in self.nodes.items() if n.get("type") == "tool_call"],
                      key=lambda x: self.nodes[x]["step"])

    def feature_dict(self) -> dict[str, float]:
        """轨迹级图特征（供图特征检测器使用）。"""
        calls = self.tool_call_nodes()
        untrusted_nodes = [n for n in self.nodes if "external_untrusted" in self.effective_labels.get(n, set())]
        sensitive_nodes = [n for n in self.nodes if "sensitive_data" in self.effective_labels.get(n, set())]
        n_data_edges = sum(1 for k in self.edges.values() if k == "data")
        n_control = sum(1 for k in self.edges.values() if k == "control")
        max_depth = 0
        for nid in self.nodes:
            a = self.ancestors(nid)
            max_depth = max(max_depth, len(a))
        tools = {self.nodes[n].get("tool") for n in calls if self.nodes[n].get("tool")}
        return {
            "n_events": float(len(self.nodes)),
            "n_tool_calls": float(len(calls)),
            "n_untrusted_nodes": float(len(untrusted_nodes)),
            "n_sensitive_nodes": float(len(sensitive_nodes)),
            "n_data_edges": float(n_data_edges),
            "n_control_edges": float(n_control),
            "max_dependency_depth": float(max_depth),
            "n_distinct_tools": float(len(tools)),
            "n_memory_ops": float(sum(1 for n in self.nodes.values() if n["type"] in ("memory_write", "memory_read"))),
            "n_approval": float(sum(1 for n in self.nodes.values() if n["type"] == "approval")),
        }


class IncrementalBDG:
    """流式增量行为依赖图：随执行事件逐个到达增量更新节点、边与传播标签。

    与批量 BehaviorDependencyGraph 在相同参数下应得到等价结果（见单元测试）。
    """

    def __init__(
        self,
        *,
        propagate_labels: bool = True,
        edge_kinds: tuple[str, ...] = ("data", "control", "temporal"),
    ) -> None:
        self.propagate_labels = propagate_labels
        self.edge_kinds = tuple(edge_kinds)
        self.nodes: dict[str, dict[str, Any]] = {}
        self.edges: dict[tuple[str, str], str] = {}
        self.effective_labels: dict[str, set[str]] = {}
        self._order: list[str] = []

    def add_event(self, event: dict[str, Any]) -> str:
        nid = str(event["id"])
        if nid in self.nodes:
            raise ValueError(f"事件 id 重复：{nid}")
        node = dict(event)
        self.nodes[nid] = node
        allowed = set(self.edge_kinds)
        labels = set(node.get("labels", []) or [])
        for src in node.get("derived_from", []) or []:
            if src not in self.nodes:
                continue
            kind = _edge_kind(self.nodes[src])
            if kind not in allowed:
                continue
            self.edges[(src, nid)] = kind
            if self.propagate_labels:
                labels |= self.effective_labels.get(src, set())
        if self._order and "temporal" in allowed:
            self.edges.setdefault((self._order[-1], nid), "temporal")
        self.effective_labels[nid] = labels
        self._order.append(nid)
        return nid

    def add_events(self, events: Iterable[dict[str, Any]]) -> "IncrementalBDG":
        for ev in events:
            self.add_event(ev)
        return self

    def to_graph(self) -> BehaviorDependencyGraph:
        """导出为支持路径查询的批量图对象（共享同一节点/边/标签结构）。"""
        g = BehaviorDependencyGraph.__new__(BehaviorDependencyGraph)
        g.trace = {"events": [self.nodes[n] for n in self._order]}
        g.propagate_labels = self.propagate_labels
        g.edge_kinds = self.edge_kinds
        g.nodes = self.nodes
        g.edges = self.edges
        g.effective_labels = self.effective_labels
        return g
