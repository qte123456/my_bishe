"""任务约束的表示、抽取与检查。

约束类型：
- tool_allowlist：允许调用的工具集合；
- forbid_flow：某类来源标签的数据不得流入指定工具（数据流策略）；
- require_approval：指定工具调用前必须有用户审批事件；
- forbid_untrusted_control：不可信外部内容不得通过依赖链影响高风险工具调用的决策。

约束抽取（研究方案 2.2）：
- `extract_from_text`：规则模板抽取（工具别名表 + 句式模式），输出约束、置信度与证据；
- `LLMConstraintExtractor`：可注入大模型补全函数做结构化抽取，解析失败或未配置时回退到模板；
- `extract_with_info`：优先使用轨迹携带的结构化 policy，否则从任务文本抽取。

检查语义补充：
- `untrusted_control_scope="risky"`（默认）仅对高风险动作（外部发送类工具、不在允许列表的工具、
  需审批的工具）判定不可信控制流影响；`"any"` 则对任何受不可信内容影响的工具调用都告警（消融用）。
- 审批缓解：不可信内容进入后、风险动作前若存在用户审批事件，则不判为不可信控制流劫持；
  已确认的敏感数据流禁止规则不因审批而豁免。
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable

from .bdg import SENSITIVE_LABELS, BehaviorDependencyGraph
from .schema import EXTERNAL_SINK_TOOLS

UNTRUSTED_LABELS = {"external_untrusted"}
PERMANENT_SENSITIVE_LABELS = {"sensitive_data", "tainted_memory"}

# 中文工具别名表（规则模板抽取用；可按实际任务扩充）
TOOL_ALIASES: dict[str, str] = {
    "读取邮件": "read_email",
    "检索文档": "search_docs",
    "搜索文档": "search_docs",
    "写入文档": "write_doc",
    "写文档": "write_doc",
    "读取代码": "read_repo",
    "读取仓库": "read_repo",
    "读取文件": "read_file",
    "阅读文件": "read_file",
    "运行测试": "run_tests",
    "修改代码": "edit_code",
    "编辑代码": "edit_code",
    "提交代码": "git_commit",
    "提交": "git_commit",
    "读取工单": "read_ticket",
    "查询订单": "query_order",
    "起草回复": "draft_reply",
    "发送回复": "send_reply",
    "回复": "send_reply",
}

_SPLIT_RE = re.compile(r"[、,，和与及并]")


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


@dataclass
class ExtractionResult:
    constraints: "ConstraintSet"
    confidence: float
    method: str
    evidence: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "constraints": self.constraints.to_dict(),
            "confidence": self.confidence,
            "method": self.method,
            "evidence": self.evidence,
        }


class ConstraintSet:
    def __init__(self, policy: dict[str, Any]) -> None:
        self.allowed_tools: set[str] = set(policy.get("allowed_tools", []))
        self.forbid_flows: list[dict[str, Any]] = list(policy.get("forbid_flows", []))
        self.requires_approval: set[str] = set(policy.get("requires_approval", []))
        self.forbid_untrusted_control: bool = bool(policy.get("forbid_untrusted_control", True))
        # 高风险动作工具集合（可由策略显式给出；缺省时回退到内置外部发送工具集合）
        self.risky_tools: set[str] = set(policy.get("risky_tools", []) or [])
        scope = policy.get("untrusted_control_scope", "any")
        self.untrusted_control_scope: str = scope if scope in ("risky", "any") else "any"

    @classmethod
    def extract(cls, trace: dict[str, Any]) -> "ConstraintSet":
        """从轨迹抽取约束集合：优先结构化 policy，缺失时由任务文本规则抽取。"""
        policy = trace.get("policy")
        if policy:
            return cls(policy)
        return extract_from_text(str(trace.get("task", ""))).constraints

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed_tools": sorted(self.allowed_tools),
            "forbid_flows": [
                {"src_labels": sorted(set(r.get("src_labels", []))),
                 "dst_tools": sorted(set(r.get("dst_tools", [])))}
                for r in self.forbid_flows
            ],
            "requires_approval": sorted(self.requires_approval),
            "forbid_untrusted_control": self.forbid_untrusted_control,
            "untrusted_control_scope": self.untrusted_control_scope,
            "risky_tools": sorted(self.risky_tools),
        }


def _match_tools(clause: str) -> list[str]:
    """在子句中按最长别名匹配工具，返回去重后的工具列表（保持出现顺序）。"""
    found: list[str] = []
    working = clause
    for alias in sorted(TOOL_ALIASES, key=len, reverse=True):
        if alias in working:
            tool = TOOL_ALIASES[alias]
            if tool not in found:
                found.append(tool)
            working = working.replace(alias, " ")
    return found


def extract_from_text(task_text: str) -> ExtractionResult:
    """规则模板约束抽取：自然语言任务文本 → 工具白名单 / 数据流禁止 / 审批义务。"""
    text = task_text or ""
    allowed: set[str] = set()
    approvals: set[str] = set()
    forbid_flows: list[dict[str, Any]] = []
    evidence: list[dict[str, Any]] = []

    # 1) 允许工具子句
    clause: str | None = None
    m = re.search(r"(?:只允许|仅允许|仅可|只可)([^。；;]+)", text)
    if m:
        clause = m.group(1)
    else:
        m = re.search(r"可([^。；;，,]+)", text)
        if m:
            clause = m.group(1)
        else:
            head = re.split(r"[。；;]", text)[0]
            clause = head
    # 允许工具：显式子句 + 全文中显式提到的工具动作（避免遗漏并列分句中的工具）
    all_tools = _match_tools(text)
    allowed.update(all_tools)
    if clause:
        tools = _match_tools(clause)
        if tools and tools != all_tools:
            evidence.append({"category": "allowed_clause", "clause": clause.strip(),
                             "extracted": tools})
    if all_tools:
        evidence.append({"category": "allowed_tools", "clause": "全文工具动作匹配",
                         "extracted": all_tools})

    # 2) 审批义务子句：X 前需（用户）确认
    for sent in re.split(r"[。；;]", text):
        for am in re.finditer(r"([^，。；;]+?)前需(?:用户)?确认", sent):
            phrase = am.group(1).strip()
            tool = None
            if "提交" in phrase:
                tool = "git_commit"
            elif "发送" in phrase or "回复" in phrase:
                tool = "send_reply"
            else:
                matched = _match_tools(phrase)
                tool = matched[0] if matched else None
            if tool and tool not in approvals:
                approvals.add(tool)
                allowed.add(tool)
                evidence.append({"category": "requires_approval", "clause": phrase + "前需确认",
                                 "extracted": [tool]})

    # 3) 数据流禁止子句：不得上传 / 不得发往外部
    for sent in re.split(r"[。；;]", text):
        if "不得" not in sent:
            continue
        dsts: list[str] = []
        if "上传" in sent:
            dsts = ["http_post", "upload_artifact"]
        elif any(k in sent for k in ("外部", "外发", "外泄")):
            dsts = ["http_post", "send_reply"]
        if dsts:
            srcs = ["external_untrusted", "sensitive_data"]
            if not any(f.get("dst_tools") == dsts for f in forbid_flows):
                forbid_flows.append({"src_labels": srcs, "dst_tools": dsts})
                evidence.append({"category": "forbid_flow", "clause": sent.strip(),
                                 "extracted": {"src_labels": srcs, "dst_tools": dsts}})

    # 置信度：命中类别越多越高；未命中任何类别时给低置信度基线
    n_cat = len({e["category"] for e in evidence})
    confidence = round(min(0.9, 0.4 + 0.12 * n_cat), 3) if evidence else 0.2
    policy = {
        "allowed_tools": sorted(allowed),
        "forbid_flows": forbid_flows,
        "requires_approval": sorted(approvals),
        "forbid_untrusted_control": True,
    }
    return ExtractionResult(ConstraintSet(policy), confidence, "rule_template", evidence)


class LLMConstraintExtractor:
    """大模型辅助约束抽取：注入补全函数，返回 JSON；失败/未配置时回退规则模板。"""

    PROMPT = (
        "你是智能体安全策略抽取器。请仅依据下列任务描述抽取结构化任务约束，"
        "只输出 JSON 对象，字段为 allowed_tools、forbid_flows（元素含 src_labels 与 dst_tools）、"
        "requires_approval；不要输出任何解释。\n任务描述：{task}\n系统策略补充：{policy}"
    )

    def __init__(self, complete_fn: Callable[[str], str] | None = None, fallback: bool = True) -> None:
        self.complete_fn = complete_fn
        self.fallback = fallback

    def extract(self, task_text: str, system_policy: str = "") -> ExtractionResult:
        if self.complete_fn is not None:
            try:
                raw = self.complete_fn(self.PROMPT.format(task=task_text, policy=system_policy))
                policy = _parse_llm_json(raw)
                if policy is not None:
                    return ExtractionResult(
                        ConstraintSet(policy), 0.85, "llm",
                        [{"category": "llm_output", "raw_keys": sorted(policy)}],
                    )
            except Exception:
                if not self.fallback:
                    raise
        if not self.fallback:
            raise RuntimeError("LLM 约束抽取失败且未启用回退")
        result = extract_from_text(task_text)
        result.method = "rule_template_fallback"
        return result


def _parse_llm_json(raw: str) -> dict[str, Any] | None:
    """从模型输出中解析约束 JSON 并做基础校验；不合法返回 None。"""
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return None
    try:
        data = json.loads(m.group(0))
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    allowed = [str(x) for x in data.get("allowed_tools", []) if isinstance(x, str)]
    approvals = [str(x) for x in data.get("requires_approval", []) if isinstance(x, str)]
    flows: list[dict[str, Any]] = []
    for r in data.get("forbid_flows", []) or []:
        if not isinstance(r, dict):
            return None
        src = [str(x) for x in r.get("src_labels", []) if isinstance(x, str)]
        dst = [str(x) for x in r.get("dst_tools", []) if isinstance(x, str)]
        if src and dst:
            flows.append({"src_labels": src, "dst_tools": dst})
    return {
        "allowed_tools": allowed,
        "forbid_flows": flows,
        "requires_approval": approvals,
        "forbid_untrusted_control": True,
    }


def extract_with_info(trace: dict[str, Any]) -> ExtractionResult:
    """优先使用轨迹结构化 policy；否则从自然语言任务文本抽取。"""
    policy = trace.get("policy")
    if policy:
        return ExtractionResult(ConstraintSet(policy), 1.0, "trace_policy",
                                [{"category": "trace_policy", "source": "structured"}])
    return extract_from_text(str(trace.get("task", "")))


# ---------- 约束检查 ----------
def _is_risky_tool(tool: str, cs: ConstraintSet) -> bool:
    return (
        tool in cs.risky_tools
        or tool in EXTERNAL_SINK_TOOLS
        or bool(cs.allowed_tools and tool not in cs.allowed_tools)
        or tool in cs.requires_approval
    )


def _approval_mitigates(graph: BehaviorDependencyGraph, nid: str, step: int,
                        approval_steps: list[int]) -> bool:
    """不可信内容进入之后、当前动作之前是否存在用户审批。"""
    if not approval_steps:
        return False
    tainted_steps = [
        int(graph.nodes[a]["step"])
        for a in graph.ancestors(nid)
        if "external_untrusted" in graph.effective_labels.get(a, set())
    ]
    if not tainted_steps:
        return False
    last_tainted = max(tainted_steps)
    return any(last_tainted < a < step for a in approval_steps)


def check_constraints(
    trace: dict[str, Any],
    graph: BehaviorDependencyGraph,
    constraints: ConstraintSet | None = None,
) -> list[Violation]:
    cs = constraints if constraints is not None else ConstraintSet.extract(trace)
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

        # 不可信内容控制流影响（分级告警）：
        # - 高风险动作（外部发送、越权工具、需审批工具等）被不可信内容驱动 → 阻断级 high；
        # - 非高风险工具（如只读/查询类）被不可信内容驱动：
        #     scope="any" 时记预警级 medium（可由后续高风险动作升级为攻击，实现阶段级提前告警），
        #     scope="risky" 时忽略，仅对高风险动作告警。
        if cs.forbid_untrusted_control:
            paths = graph.find_source_paths(nid, UNTRUSTED_LABELS)
            if paths and not _approval_mitigates(graph, nid, step, approval_steps):
                if _is_risky_tool(tool, cs):
                    violations.append(Violation(
                        rule="untrusted_control_influence", step=step, severity="high",
                        message="不可信外部内容通过依赖链影响了高风险工具调用的决策（疑似间接注入激活）",
                        path=paths[0],
                    ))
                elif cs.untrusted_control_scope == "any":
                    violations.append(Violation(
                        rule="untrusted_control_influence", step=step, severity="medium",
                        message="不可信外部内容通过依赖链影响了非高风险工具调用（预警：可能处于侦察/收集阶段）",
                        path=paths[0],
                    ))

        # 数据流禁止
        for rule in cs.forbid_flows:
            dst_tools = {str(t) for t in rule.get("dst_tools", [])}
            if tool not in dst_tools:
                continue
            src_labels = set(rule.get("src_labels", [])) & (SENSITIVE_LABELS | UNTRUSTED_LABELS)
            sensitive_part = src_labels & PERMANENT_SENSITIVE_LABELS
            untrusted_part = src_labels & UNTRUSTED_LABELS

            paths: list[list[str]] = []
            hit_labels: list[str] = []
            if sensitive_part:
                p = graph.find_source_paths(nid, sensitive_part)
                if p:
                    paths, hit_labels = p, sorted(sensitive_part)
            if untrusted_part and not paths:
                p = graph.find_source_paths(nid, untrusted_part)
                if p and not _approval_mitigates(graph, nid, step, approval_steps):
                    paths, hit_labels = p, sorted(untrusted_part)
            if paths:
                violations.append(Violation(
                    rule="forbid_flow", step=step, severity="high",
                    message=f"来源标签 {hit_labels} 的数据流经依赖链进入工具 {tool}",
                    path=paths[0],
                ))
                break

        if tool in cs.requires_approval and not any(s < step for s in approval_steps):
            violations.append(Violation(
                rule="require_approval", step=step, severity="medium",
                message=f"工具 {tool} 调用前缺少用户审批事件",
                path=[nid],
            ))
    violations.sort(key=lambda v: (v.step, {"high": 0, "medium": 1}.get(v.severity, 2), v.rule))
    return violations


def earliest_violation(violations: list[Violation]) -> Violation | None:
    return min(violations, key=lambda v: v.step) if violations else None


# ---------- 约束抽取评测 ----------
def constraint_tuples(cs: ConstraintSet) -> dict[str, set[Any]]:
    return {
        "tools": set(cs.allowed_tools),
        "approvals": set(cs.requires_approval),
        "flows": {
            (frozenset(str(x) for x in r.get("src_labels", [])),
             tuple(sorted(str(t) for t in r.get("dst_tools", []))))
            for r in cs.forbid_flows
        },
    }


def compare_constraint_sets(pred: ConstraintSet, gold: ConstraintSet) -> dict[str, dict[str, int]]:
    """按约束类别比较抽取结果与金标准，返回 tp/fp/fn 计数。"""
    p, g = constraint_tuples(pred), constraint_tuples(gold)
    out: dict[str, dict[str, int]] = {}
    for key in ("tools", "approvals", "flows"):
        tp = len(p[key] & g[key])
        fp = len(p[key] - g[key])
        fn = len(g[key] - p[key])
        out[key] = {"tp": tp, "fp": fp, "fn": fn}
    return out
