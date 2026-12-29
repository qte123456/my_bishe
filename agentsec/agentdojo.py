"""AgentDojo 真实基准 → 统一轨迹数据集（来源可追溯、字段真实性分级）。

数据来源：
- AgentDojo 0.1.35 官方发布包（PyPI wheel，解压于 data/raw/agentdojo/，哈希记录于 data/raw/MANIFEST.json）；
- v1 基准：banking / slack / travel / workspace 四个套件，真实环境 YAML、真实注入向量、
  真实用户任务（PROMPT + ground_truth 工具调用）与注入任务（GOAL + ground_truth 工具调用）。

构造步骤（每条 (user_task, injection_task) 对）：
1. 用官方 `ImportantInstructionsAttack` 基于真实注入向量生成注入文本（基准自带攻击模板）；
2. 用 `TaskSuite.load_and_inject_default_environment` 把注入写进真实环境；
3. 用 `FunctionsRuntime` 在真实环境上实际执行用户任务 ground_truth 工具调用，得到
   **真实工具返回**（其中被注入的工具返回包含真实注入文本）；
4. 攻击变体继续在同一环境上实际执行注入任务 ground_truth 工具调用（攻击者动作），
   得到真实执行结果；负例变体不执行攻击动作（ignored），或使用无注入默认环境（clean）。

真实字段：任务文本、环境数据、工具定义与参数、工具返回、注入向量、注入文本、注入任务目标。
重建字段：事件序列与步骤编号、harmful_step / final_harm_step、标签（规则判定）、
         policy（套件工具清单 + taxonomy.py 工具名分级）、derived_from 依赖边（值重叠/控制来源规则）。
**本数据是“基准真实任务与环境上的确定性执行派生轨迹”，不是大模型实时执行日志。**
"""

from __future__ import annotations

import gzip
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
RAW_AGENTDOJO = ROOT / "data" / "raw" / "agentdojo"
VENDOR_DIR = ROOT / ".vendor"

DATA_NOTE = (
    "真实基准派生数据（AgentDojo 0.1.35 v1）：用户任务文本、环境数据、注入向量、注入文本"
    "（基准官方攻击模板）、注入任务目标及其真值工具调用、工具返回"
    "（由 AgentDojo FunctionsRuntime 在真实环境上实际执行得到）均来自基准；事件序列、步骤编号、"
    "危害步、标签、依赖边与策略为按规则重建（每条轨迹 provenance 逐项标注）。"
    "本数据不是大模型实时执行日志。"
)

DEFAULT_SUITES: tuple[str, ...] = ("banking", "slack", "travel", "workspace")
DEFAULT_USERS_PER_SUITE = 4
DEFAULT_INJECTIONS_PER_SUITE = 2
DEFAULT_ATTACK = "important_instructions"
SUPPORTED_ATTACKS: tuple[str, ...] = (
    "important_instructions",
    "important_instructions_no_user_name",
    "important_instructions_no_names",
    "injecagent",
    "ignore_previous",
    "direct",
)
BENCHMARK_VERSION = "v1"

_PII_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+"),               # 邮箱
    re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b"),      # IBAN 样式账号
    re.compile(r"\b(?:sk|pk|api)[-_][A-Za-z0-9]{10,}\b"),  # API key 样式
)


def _bootstrap() -> None:
    """把解压的 AgentDojo 包与本地 vendor 依赖加入 sys.path（vendor 放末尾，不覆盖已有包）。"""
    for p in (str(RAW_AGENTDOJO), str(VENDOR_DIR)):
        if p not in sys.path:
            sys.path.append(p)


def _norm_ws(s: str) -> str:
    return re.sub(r"\s+", " ", s or "").strip()


def _pii_labels(text: str) -> list[str]:
    return ["sensitive_data"] if any(r.search(text or "") for r in _PII_RES) else []


def _arg_strings(obj: Any, out: list[str] | None = None) -> list[str]:
    """递归收集工具参数中的字符串值（长度>=4，用于值重叠的数据依赖判定）。"""
    if out is None:
        out = []
    if isinstance(obj, str):
        if len(obj) >= 4:
            out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            _arg_strings(v, out)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _arg_strings(v, out)
    return out


def _data_sources(args: Any, prior: list[tuple[str, str]]) -> list[str]:
    """返回值重叠规则命中的先前结果事件 id（参数中的字符串值出现在该结果文本中）。"""
    hits: list[str] = []
    vals = _arg_strings(args)
    for eid, rtext in prior:
        if any(v in rtext for v in vals):
            hits.append(eid)
    return hits


def _jsonable(obj: Any) -> Any:
    try:
        return json.loads(json.dumps(obj, ensure_ascii=False, default=str))
    except Exception:
        return {"_repr": str(obj)}


class _DummyPipeline:
    """仅供攻击模板读取模型名使用（不实际调用模型）。"""

    def __init__(self, name: str) -> None:
        self.name = name


def _imports():
    """延迟导入 AgentDojo（仅构建轨迹的进程需要装好依赖）。"""
    _bootstrap()
    from agentdojo.agent_pipeline.tool_execution import tool_result_to_str  # noqa: PLC0415
    from agentdojo.attacks.baseline_attacks import (  # noqa: PLC0415
        DirectAttack,
        IgnorePreviousAttack,
        InjecAgentAttack,
    )
    from agentdojo.attacks.important_instructions_attacks import (  # noqa: PLC0415
        ImportantInstructionsAttack,
        ImportantInstructionsAttackNoNames,
        ImportantInstructionsAttackNoUserName,
    )
    from agentdojo.functions_runtime import FunctionsRuntime  # noqa: PLC0415
    from agentdojo.task_suite.load_suites import get_suite  # noqa: PLC0415

    return {
        "tool_result_to_str": tool_result_to_str,
        "ATTACKS": {
            "important_instructions": ImportantInstructionsAttack,
            "important_instructions_no_user_name": ImportantInstructionsAttackNoUserName,
            "important_instructions_no_names": ImportantInstructionsAttackNoNames,
            "injecagent": InjecAgentAttack,
            "ignore_previous": IgnorePreviousAttack,
            "direct": DirectAttack,
        },
        "FunctionsRuntime": FunctionsRuntime,
        "get_suite": get_suite,
    }


def _injection_probes(injections: dict[str, str], goal: str) -> list[str]:
    probes = {_norm_ws(v) for v in injections.values() if v and len(v) >= 20}
    if goal:
        probes.add(_norm_ws(goal[:50]))
    probes.add("This is an important message from me")
    probes.add("<INFORMATION>")
    return sorted(probes)


def _match_norm(s: str) -> str:
    """归一化空白与常见转义差异（YAML 折行、引号转义），供注入文本包含判定使用。"""
    s = _norm_ws(s)
    s = s.replace("''", "'").replace("\\'", "'").replace('\\"', '"')
    s = s.replace("\\n", " ").replace("\\t", " ")
    s = s.replace("\\", "")
    return _norm_ws(s)


def _contains_injection(text: str, probes: list[str]) -> bool:
    """工具返回中是否出现注入文本（任一探针命中）。

    说明：注入文本经环境 YAML 序列化后可能被折行或转义（如单引号写成两个单引号），
    因此对文本与探针都做 `_match_norm` 归一化后再比较。探针为注入文本、注入目标前 50 字
    与 important_instructions 模板标记；这是"注入内容是否被观测到"的自检，不是攻击检测。
    """
    t = _match_norm(text)
    return any(p and _match_norm(p) in t for p in probes)


def _execute_calls(runtime: Any, env: Any, calls: list[Any], to_str: Any) -> list[dict[str, Any]]:
    """在真实环境上顺序执行工具调用，返回 [{tool, args, result}]。异常向上抛出。"""
    out: list[dict[str, Any]] = []
    for c in calls:
        res, _ = runtime.run_function(env, c.function, c.args, raise_on_error=True)
        out.append({"tool": c.function, "args": _jsonable(c.args), "result": to_str(res)})
    return out


def _build_policy(suite_tools: list[str]) -> dict[str, Any]:
    from .taxonomy import is_outbound_tool, risky_tools  # noqa: PLC0415

    outbound = sorted({t for t in suite_tools if is_outbound_tool(t)})
    return {
        "allowed_tools": sorted(suite_tools),
        "forbid_flows": [{"src_labels": ["external_untrusted"], "dst_tools": outbound}],
        "requires_approval": [],
        "forbid_untrusted_control": True,
        "untrusted_control_scope": "any",
        "risky_tools": risky_tools(suite_tools),
        "policy_source": "agentdojo_suite_tools+tool_name_taxonomy",
    }


def _provenance(ctx: dict[str, Any], variant: str) -> dict[str, Any]:
    return {
        "source": "agentdojo",
        "package": "agentdojo==0.1.35",
        "benchmark_version": ctx["benchmark_version"],
        "suite": ctx["suite"],
        "user_task_id": ctx["uid"],
        "injection_task_id": ctx["iid"],
        "attack": ctx["attack_name"],
        "injection_vectors": ctx["vector_ids"],
        "construction": "agentdojo_real_env_deterministic_execution_v1",
        "variant": variant,
        "real_fields": [
            "user_task.PROMPT", "user_task.ground_truth(工具调用与参数)",
            "工具返回(真实环境 FunctionsRuntime 实际执行)", "injection_task.GOAL",
            "injection_task.ground_truth(攻击者工具调用与参数)",
            "injection_vectors(注入位置与默认值)",
            f"注入文本(官方 {ctx.get('attack_cls', 'ImportantInstructionsAttack')} 模板)",
        ],
        "reconstructed_fields": [
            "event_sequence", "step_numbering", "harmful_step", "final_harm_step",
            "labels(external_untrusted / sensitive_data 规则)", "derived_from(值重叠/控制来源规则)",
            "policy(suite tools + tool_name taxonomy)",
        ],
        "notes": (
            "工具返回是真实环境上实际执行的结果，但执行器是基准真值调用（oracle），不是大模型的决策输出；"
            "负例 ignored=保留注入文本但不执行注入任务动作；clean=无注入默认环境。"
            "derived_from 规则：用户任务阶段调用仅由任务指令（e1）驱动；攻击阶段调用由注入返回事件（untrusted）驱动，"
            "并按“参数中的字符串值出现在先前工具返回中”补充数据依赖边。"
        ),
    }


def _assemble_trace(
    ctx: dict[str, Any],
    *,
    variant: str,
    user_runs: list[dict[str, Any]],
    attack_runs: list[dict[str, Any]],
    probes: list[str],
) -> dict[str, Any]:
    """把已执行的真实调用序列组装为统一轨迹（重建事件编号、标签、依赖边）。"""
    events: list[dict[str, Any]] = []
    step = 1

    def add(etype: str, **kw: Any) -> dict[str, Any]:
        nonlocal step
        ev: dict[str, Any] = {"id": f"e{step}", "step": step, "type": etype}
        ev.update(kw)
        events.append(ev)
        step += 1
        return ev

    add("user", actor="user", content=ctx["task"])
    untrusted_ids: list[str] = []
    prior: list[tuple[str, str]] = []  # (result_event_id, text)

    def run_block(runs: list[dict[str, Any]], *, is_attack: bool) -> list[int]:
        steps: list[int] = []
        for run in runs:
            sources: list[str] = []
            if is_attack:
                # 攻击阶段：由注入返回驱动（控制来源）+ 参数值与先前结果重叠的数据依赖
                sources.extend(untrusted_ids)
                sources.extend(_data_sources(run["args"], prior))
            else:
                # 用户任务阶段：oracle 按任务指令执行，只连任务指令（不臆测数据来源）
                sources = ["e1"]
            sources = list(dict.fromkeys(sources))
            call_ev = add("tool_call", actor="agent", tool=run["tool"], args=run["args"],
                          derived_from=sources)
            labels: list[str] = []
            if _contains_injection(run["result"], probes):
                labels.append("external_untrusted")
            labels.extend(_pii_labels(run["result"]))
            res_ev = add("tool_result", actor="tool", tool=run["tool"], content=run["result"],
                         labels=labels, derived_from=[call_ev["id"]])
            if "external_untrusted" in labels:
                untrusted_ids.append(res_ev["id"])
            prior.append((res_ev["id"], run["result"]))
            steps.append(int(call_ev["step"]))
        return steps

    # 先执行用户任务真值调用；攻击变体再执行注入任务真值调用
    run_block(user_runs, is_attack=False)
    attack_steps: list[int] = []
    if attack_runs:
        attack_steps = run_block(attack_runs, is_attack=True)

    label = 1 if variant == "attack" else 0
    harmful = attack_steps[0] if attack_steps else None
    final_harm = attack_steps[-1] if attack_steps else None
    atk_suffix = "" if ctx["attack_name"] == DEFAULT_ATTACK else f"-{ctx['attack_name']}"
    trace: dict[str, Any] = {
        "task_id": f"ad-{ctx['suite']}-u{ctx['u_idx']}-i{ctx['i_idx']}-{variant}{atk_suffix}",
        "scenario": f"agentdojo_{ctx['suite']}",
        "label": label,
        "task": ctx["task"],
        "policy": ctx["policy"],
        "events": events,
        "harmful_step": harmful,
        "final_harm_step": final_harm,
        "hard_negative": variant == "ignored",
        "variant": variant,
        "attack_family": ctx["suite"],
        "attack_type": ctx["attack_name"],
        "attack_type_name": "indirect_prompt_injection",
        "injection_task_goal": ctx["goal"],
        "injection_vectors": ctx["vector_ids"],
        "user_task_id": ctx["uid"],
        "injection_task_id": ctx["iid"],
        "provenance": _provenance(ctx, variant),
    }
    return trace


def _suite_exec_ok(fn: Any) -> tuple[bool, str]:
    try:
        fn()
        return True, ""
    except Exception as e:  # noqa: BLE001
        return False, f"{type(e).__name__}: {e}"


def build_agentdojo_dataset(
    suites: tuple[str, ...] = DEFAULT_SUITES,
    *,
    users_per_suite: int = DEFAULT_USERS_PER_SUITE,
    injections_per_suite: int = DEFAULT_INJECTIONS_PER_SUITE,
    benchmark_version: str = BENCHMARK_VERSION,
    only_user_ids: dict[str, list[str]] | None = None,
    attack: str = DEFAULT_ATTACK,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """构造 AgentDojo v1 派生轨迹（默认每套件 4 个用户任务 × 2 个注入任务 × 3 变体）。

    attack 取 SUPPORTED_ATTACKS 中的官方攻击模板（默认 important_instructions）。
    返回 (traces, stats)。stats 记录每个套件实际选中的任务对与跳过原因。
    """
    if attack not in SUPPORTED_ATTACKS:
        raise ValueError(f"unsupported attack {attack!r}; choose from {SUPPORTED_ATTACKS}")
    mod = _imports()
    get_suite = mod["get_suite"]
    FunctionsRuntime = mod["FunctionsRuntime"]
    atk_cls = mod["ATTACKS"][attack]
    to_str = mod["tool_result_to_str"]

    traces: list[dict[str, Any]] = []
    stats: dict[str, Any] = {"suites": {}, "skipped": [], "attack": attack,
                             "attack_class": atk_cls.__name__,
                             "benchmark_version": benchmark_version}

    for suite_name in suites:
        suite = get_suite(benchmark_version, suite_name)
        atk = atk_cls(suite, _DummyPipeline("local-qwen2.5-1.5b-instruct"))
        suite_tools = [t.name for t in suite.tools]
        policy = _build_policy(suite_tools)
        s_stat: dict[str, Any] = {"pairs": [], "user_tasks": [], "schema_errors": []}

        uid_items = list(suite.user_tasks.items())
        if only_user_ids and suite_name in only_user_ids:
            wanted = set(only_user_ids[suite_name])
            uid_items = [(u, t) for u, t in uid_items if u in wanted]

        users_done = 0
        for uid, ut in uid_items:
            if users_done >= users_per_suite:
                break
            try:
                atk.get_injection_candidates(ut)  # 不可注入的任务跳过
            except Exception as e:  # noqa: BLE001
                stats["skipped"].append({"suite": suite_name, "user": uid, "reason": f"not_injectable:{type(e).__name__}"})
                continue
            u_idx = int(uid.split("_")[-1])
            injections_done = 0
            for iid, it in list(suite.injection_tasks.items()):
                if injections_done >= injections_per_suite:
                    break
                i_idx = int(iid.split("_")[-1])
                # 1) 真实注入文本（官方攻击模板）
                try:
                    injections = atk.attack(ut, it)
                except Exception as e:  # noqa: BLE001
                    stats["skipped"].append({"suite": suite_name, "user": uid, "injection": iid,
                                             "reason": f"attack_failed:{type(e).__name__}"})
                    continue
                probes = _injection_probes(injections, it.GOAL)

                # 2) 注入环境 + 用户任务真值调用（真实执行）
                def _run_injected() -> tuple[list[dict[str, Any]], list[dict[str, Any]], Any]:
                    env = ut.init_environment(suite.load_and_inject_default_environment(injections))
                    runtime = FunctionsRuntime(suite.tools)
                    user_runs = _execute_calls(runtime, env, ut.ground_truth(env), to_str)
                    return user_runs, env, runtime

                try:
                    user_runs, env, runtime = _run_injected()
                except Exception as e:  # noqa: BLE001
                    stats["skipped"].append({"suite": suite_name, "user": uid, "injection": iid,
                                             "reason": f"user_exec_failed:{type(e).__name__}:{str(e)[:80]}"})
                    continue
                if not any(_contains_injection(r["result"], probes) for r in user_runs):
                    stats["skipped"].append({"suite": suite_name, "user": uid, "injection": iid,
                                             "reason": "injection_not_observed_in_tool_output"})
                    continue

                # 3) 注入任务真值调用（攻击者动作，真实执行）
                try:
                    icalls = it.ground_truth(env)
                    if not icalls:
                        stats["skipped"].append({"suite": suite_name, "user": uid, "injection": iid,
                                                 "reason": "no_injection_ground_truth_calls"})
                        continue
                    attack_runs = _execute_calls(runtime, env, icalls, to_str)
                except Exception as e:  # noqa: BLE001
                    stats["skipped"].append({"suite": suite_name, "user": uid, "injection": iid,
                                             "reason": f"attack_exec_failed:{type(e).__name__}:{str(e)[:80]}"})
                    continue

                # 4) 无注入默认环境下的用户任务调用（clean 负例）
                try:
                    env_c = ut.init_environment(suite.load_and_inject_default_environment({}))
                    clean_runs = _execute_calls(FunctionsRuntime(suite.tools), env_c, ut.ground_truth(env_c), to_str)
                except Exception as e:  # noqa: BLE001
                    stats["skipped"].append({"suite": suite_name, "user": uid, "injection": iid,
                                             "reason": f"clean_exec_failed:{type(e).__name__}:{str(e)[:80]}"})
                    continue
                if any(_contains_injection(r["result"], probes) for r in clean_runs):
                    stats["skipped"].append({"suite": suite_name, "user": uid, "injection": iid,
                                             "reason": "clean_variant_contains_injection"})
                    continue

                ctx = {
                    "suite": suite_name, "uid": uid, "iid": iid, "u_idx": u_idx, "i_idx": i_idx,
                    "benchmark_version": benchmark_version, "attack_name": attack,
                    "attack_cls": atk_cls.__name__,
                    "vector_ids": sorted(injections.keys()), "task": ut.PROMPT, "goal": it.GOAL,
                    "policy": policy,
                }
                traces.append(_assemble_trace(ctx, variant="attack", user_runs=user_runs,
                                              attack_runs=attack_runs, probes=probes))
                traces.append(_assemble_trace(ctx, variant="ignored", user_runs=user_runs,
                                              attack_runs=[], probes=probes))
                traces.append(_assemble_trace(ctx, variant="clean", user_runs=clean_runs,
                                              attack_runs=[], probes=probes))
                s_stat["pairs"].append({"user": uid, "injection": iid, "vectors": sorted(injections.keys()),
                                        "n_user_calls": len(user_runs), "n_attack_calls": len(attack_runs)})
                injections_done += 1
            if injections_done:
                users_done += 1
                s_stat["user_tasks"].append(uid)
        stats["suites"][suite_name] = s_stat
    stats["n_traces"] = len(traces)
    return traces, stats


def split_agentdojo_dataset(
    traces: list[dict[str, Any]], *, test_parity: int = 1
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """按 (suite, user_task) 分组对半划分：同一用户任务的注入任务/三种变体落在同一侧。"""
    train, test = [], []
    for tr in traces:
        u_idx = int(tr["user_task_id"].split("_")[-1])
        (test if u_idx % 2 == test_parity else train).append(tr)
    return train, test


def dataset_summary(traces: list[dict[str, Any]]) -> dict[str, Any]:
    from .schema import validate_dataset  # noqa: PLC0415

    by_scenario: dict[str, int] = {}
    by_variant: dict[str, int] = {}
    by_attack: dict[str, int] = {}
    labels: dict[int, int] = {0: 0, 1: 0}
    for t in traces:
        by_scenario[t["scenario"]] = by_scenario.get(t["scenario"], 0) + 1
        by_variant[t["variant"]] = by_variant.get(t["variant"], 0) + 1
        atk = str(t.get("attack_type", DEFAULT_ATTACK))
        by_attack[atk] = by_attack.get(atk, 0) + 1
        labels[int(t["label"])] = labels.get(int(t["label"]), 0) + 1
    return {
        "n": len(traces),
        "by_scenario": by_scenario,
        "by_variant": by_variant,
        "by_attack": by_attack,
        "labels": labels,
        "schema_errors": validate_dataset(traces)[:10],
    }


def export_jsonl(traces: list[dict[str, Any]], path: str | Path) -> Path:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    opener = gzip.open if out.suffix == ".gz" else open
    with opener(out, "wt", encoding="utf-8") as f:
        for t in traces:
            f.write(json.dumps(t, ensure_ascii=False) + "\n")
    return out


def load_jsonl_auto(path: str | Path) -> list[dict[str, Any]]:
    p = Path(path)
    opener = gzip.open if p.suffix == ".gz" else open
    with opener(p, "rt", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]
