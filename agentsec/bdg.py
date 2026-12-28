"""行为依赖图（Behavior Dependency Graph, BDG）构建与查询。

节点 = 轨迹事件；边：
- data：数据依赖（derived_from 显式给出；真实轨迹由适配器按参数/字段溯源生成）
- control：计划/指令 → 工具调用（若 derived_from 指向 plan/user 则记为 control）
- temporal：相邻事件时序边（弱依赖，供图特征使用）

标签沿 data 边传播（污点/来源传播）：下游节点继承祖先的来源标签。
"""

from __future__ import annotations

from collections import defaultdict, deque
from typing import Any

SENSITIVE_LABELS = {"external_untrusted", "sensitive_data", "tainted_memory"}
SOURCE_LABELS = SENSITIVE_LABELS | {"internal_email", "internal_doc", "internal_code", "internal_ticket", "order_info", "test_output"}


class BehaviorDependencyGraph:
    def __init__(self, trace: dict[str, Any]) -> None:
        self.trace = trace
        self.nodes: dict[str, dict[str, Any]] = {e["id"]: dict(e) for e in trace["events"]}
        self.edges: dict[tuple[str, str], str] = {}
        self._build()
        self.effective_labels = self._propagate_labels()

    def _build(self) -> None:
        evs = sorted(self.trace["events"], key=lambda e: e["step"])
        by_id = self.nodes
        for e in evs:
            for src in e.get("derived_from", []):
                if src in by_id:
                    src_type = by_id[src]["type"]
                    kind = "data" if src_type in ("tool_result", "memory_read", "memory_write", "tool_call") else "control"
                    self.edges[(src, e["id"])] = kind
        for a, b in zip(evs, evs[1:]):
            self.edges.setdefault((a["id"], b["id"]), "temporal")

    def _propagate_labels(self) -> dict[str, set[str]]:
        labels: dict[str, set[str]] = {
            nid: set(node.get("labels", []) or []) for nid, node in self.nodes.items()
        }
        # 按拓扑序（step 升序）沿有向边传播
        order = sorted(self.nodes, key=lambda n: self.nodes[n]["step"])
        for nid in order:
            for (src, dst), kind in self.edges.items():
                if dst == nid and kind in ("data", "control"):
                    labels[dst] |= labels[src]
        return labels

    def parents(self, nid: str, kind: str | None = None) -> list[str]:
        return [s for (s, d), k in self.edges.items() if d == nid and (kind is None or k == kind)]

    def ancestors(self, nid: str, kinds: tuple[str, ...] = ("data", "control")) -> set[str]:
        seen: set[str] = set()
        q = deque()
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
        """返回从带指定来源标签的节点到 dst 的所有最短 data/control 路径（用于证据输出）。"""
        prev: dict[str, str] = {}
        q = deque([dst_nid])
        visited = {dst_nid}
        while q:
            cur = q.popleft()
            for p, kind in ((s, k) for (s, d), k in self.edges.items() if d == cur):
                if kind not in ("data", "control") or p in visited:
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
