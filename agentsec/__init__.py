"""基于任务约束与行为依赖图的大模型智能体多阶段攻击检测原型。"""

from .adapters import (
    adapt_agentdojo_like,
    adapt_injecagent_like,
    adapt_tau_bench_like,
    load_unified_jsonl,
)
from .bdg import BehaviorDependencyGraph, IncrementalBDG
from .constraints import (
    ConstraintSet,
    ExtractionResult,
    LLMConstraintExtractor,
    Violation,
    check_constraints,
    extract_from_text,
)
from .detector import (
    ConstrainedGraphDetector,
    LogisticGraphDetector,
    LogisticTextDetector,
    allowlist_only_detector,
    constraints_no_graph_detector,
    evaluate,
    keyword_step_detector,
)
from .metrics import evaluate_detector
from .schema import validate_dataset, validate_trace
from .stages import annotate_stages, stage_features
from .synth import generate_dataset

__all__ = [
    "BehaviorDependencyGraph", "IncrementalBDG", "ConstraintSet", "ExtractionResult",
    "Violation", "LLMConstraintExtractor", "check_constraints", "extract_from_text",
    "ConstrainedGraphDetector", "LogisticGraphDetector", "LogisticTextDetector",
    "keyword_step_detector", "allowlist_only_detector", "constraints_no_graph_detector",
    "evaluate", "evaluate_detector", "validate_trace", "validate_dataset",
    "annotate_stages", "stage_features", "generate_dataset",
    "adapt_agentdojo_like", "adapt_injecagent_like", "adapt_tau_bench_like",
    "load_unified_jsonl",
]
