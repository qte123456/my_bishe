#!/usr/bin/env python3
"""小范围/主实验入口：python run_experiments.py --n 12"""

from __future__ import annotations

import argparse
import json

from agentsec.experiments import run_experiments


def main() -> None:
    ap = argparse.ArgumentParser(description="多阶段攻击检测原型实验")
    ap.add_argument("--n", type=int, default=12, help="每个场景的良性/攻击轨迹数（默认 12）")
    ap.add_argument("--seed", type=int, default=20261228, help="随机种子")
    ap.add_argument("--no-ablations", action="store_true", help="跳过消融实验")
    ap.add_argument("--no-robustness", action="store_true", help="跳过鲁棒性测试")
    args = ap.parse_args()

    res = run_experiments(
        n_per_scenario=args.n,
        seed=args.seed,
        run_ablations=not args.no_ablations,
        run_robustness=not args.no_robustness,
    )
    summary = {
        "meta": res["meta"],
        "extraction_micro": res["extraction"]["micro"],
        "main": {k: {m: v[m] for m in ("precision", "recall", "f1", "fpr", "auroc",
                                        "early_interception_rate", "early_warning_rate",
                                        "latency_ms_mean")} for k, v in res["main"].items()},
        "ablations": {k: {"base": v.get("_base"), **{m: v[m] for m in ("precision", "recall", "f1", "fpr",
                                                                        "early_interception_rate",
                                                                        "early_warning_rate")}}
                      for k, v in res["ablations"].items()},
        "robustness": {variant: {det: {m: val[m] for m in ("precision", "recall", "f1", "fpr",
                                                             "early_interception_rate")}
                                  for det, val in per.items()}
                       for variant, per in res["robustness"].items()},
        "paths": res["paths"],
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
