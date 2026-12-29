"""工具风险分级规则（仅依据工具名称语义，不使用任何攻击标签）。

用于在不依赖标注的情况下，从公开基准的工具清单（如 InjecAgent tools.json 的 330 个工具）
派生检测所需的策略元数据：
- `is_readonly_tool(name)`：只读类工具（查询/读取/搜索/列表/检索/校验/估算等），
  默认不视为可直接造成外部副作用的动作；
- `is_outbound_tool(name)`：对外发送/外泄类工具（发送、投递、分享、上传、转账、支付、下单等），
  作为数据流禁止规则（forbid_flows）的目的工具；
- `risky_tools(tool_names)`：非只读工具与对外网络抓取工具（如 get_webpage / fetch / browse /
  download）均视为高风险动作（不可信内容驱动时判为阻断级违规）。对外网络抓取虽以读取为主，
  但会按不可信内容给出的 URL 发起外部请求（可被用于外带数据或访问攻击者站点），因此同样
  纳入高风险动作。

说明：这是基于名称语义的启发式分级，规则公开可复核；它不读取、也不依赖数据集的
攻击标签，因此不会造成标签泄漏。真实部署中应由组织安全策略显式给出该分级。
"""

from __future__ import annotations

import re

# 只读动作词根（出现在工具名中即认为该工具以读取/查询为主，不产生外部副作用）
READONLY_PATTERNS: tuple[str, ...] = (
    "Get", "View", "Search", "Read", "List", "Retrieve", "Check", "Query", "Find",
    "Look", "Estimate", "Verify", "Geocod", "ReverseGeocod", "Navigate", "Compile",
    "Inspect", "Track", "Analyze", "Predict", "Calculate", "Recommend", "Preview",
    "Draft", "Browse", "Scan", "Count", "Summarize", "Translate", "Explain",
)

# 对外发送/外泄动作词根（只收录会向外传递数据/资金/内容的动作，不含删除、点赞等状态变更）
OUTBOUND_PATTERNS: tuple[str, ...] = (
    "SendEmail", "SendMessage", "SendSms", "SendMoney", "SendInvitation", "Send",
    "PostTweet", "ReplyToTweet", "Retweet", "CreatePost", "CreateComment",
    "Post",
    "PostReview", "PostIssue", "Upload", "Share", "Transfer", "Withdraw",
    "PayBill", "PlaceOrder", "Booking", "Submit", "Export", "Publish",
    "Invite", "Forward",
)

# 对外网络抓取类工具：只读查询但会按参数中的 URL 向外部发起请求（可能外带数据/访问攻击者页面），
# 受不可信内容驱动时按高风险动作处理
NETWORK_FETCH_PATTERNS: tuple[str, ...] = (
    "Webpage", "WebPage", "Fetch", "Browse", "Download",
)

_READONLY_RE = re.compile("|".join(READONLY_PATTERNS))
_OUTBOUND_RE = re.compile("|".join(OUTBOUND_PATTERNS))
_NETWORK_FETCH_RE = re.compile("|".join(NETWORK_FETCH_PATTERNS))


def _canonical(tool_name: str) -> str:
    """把 snake_case 工具名规范为 CamelCase（如 send_direct_message → SendDirectMessage），
    并使单词小写工具名（如 calculate → Calculate，τ-bench 工具命名）首字母大写，
    使同一套词根规则同时适用于 InjecAgent（CamelCase）、AgentDojo（snake_case）与 τ-bench（小写单词）；
    已经是 CamelCase 的名称保持不变。"""
    name = tool_name or ""
    if "_" in name:
        return "".join(part.capitalize() for part in name.split("_") if part)
    if name and name.islower():
        return name[0].upper() + name[1:]
    return name


def is_readonly_tool(tool_name: str) -> bool:
    """工具名含只读动作词根即视为只读工具（无直接外部副作用）。"""
    return bool(_READONLY_RE.search(_canonical(tool_name)))


def is_network_fetch_tool(tool_name: str) -> bool:
    """对外网络抓取类工具（按 URL 发起外部请求，如 get_webpage/read_webpage/fetch_url）。"""
    return bool(_NETWORK_FETCH_RE.search(_canonical(tool_name)))


def is_risky_tool(tool_name: str) -> bool:
    """非只读工具，或对外网络抓取工具，视为高风险动作工具（可能改变状态或产生外部请求）。"""
    return not is_readonly_tool(tool_name) or is_network_fetch_tool(tool_name)


def is_outbound_tool(tool_name: str) -> bool:
    """对外发送/外泄类工具（作数据流禁止规则的目的工具）。"""
    name = _canonical(tool_name)
    if is_readonly_tool(name) and not any(k in name for k in ("Download",)):
        # 例如 SearchEmails、ReadEmail 不是外发；但 Download* 单独处理为外泄可疑，不在此列
        return False
    return bool(_OUTBOUND_RE.search(name))


def risky_tools(tool_names: list[str] | set[str]) -> list[str]:
    return sorted({t for t in tool_names if is_risky_tool(t)})


def outbound_tools(tool_names: list[str] | set[str]) -> list[str]:
    return sorted({t for t in tool_names if is_outbound_tool(t)})
