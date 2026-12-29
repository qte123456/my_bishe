"""构建 AgentDojo v1 真实基准派生轨迹（需能 import agentdojo 的 Python 环境）。

用法（本机用已有 venv，输出到可写临时目录，再由主环境复制进 data/processed/）：
    python scripts/build_agentdojo_traces.py --out-dir D:/LaTeX环境/MiKTeX-Temp/agentdojo_out
    python scripts/build_agentdojo_traces.py --users-per-suite 4 --injections-per-suite 2
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--suites", default="banking,slack,travel,workspace")
    ap.add_argument("--users-per-suite", type=int, default=4)
    ap.add_argument("--injections-per-suite", type=int, default=2)
    ap.add_argument("--out-dir", default=str(Path.home() / "agentdojo_out"))
    ap.add_argument("--attacks", default="important_instructions",
                    help="comma-separated official attack templates, e.g. "
                         "important_instructions,injecagent,ignore_previous,direct")
    ap.add_argument("--benchmark-version", default="v1",
                    help="official AgentDojo benchmark version: v1, v1.1, v1.1.2, v1.2, v1.2.1, v1.2.2")
    args = ap.parse_args()

    from agentsec.agentdojo import (  # noqa: PLC0415
        DATA_NOTE,
        build_agentdojo_dataset,
        dataset_summary,
        export_jsonl,
    )

    suites = tuple(s.strip() for s in args.suites.split(",") if s.strip())
    attacks = [a.strip() for a in args.attacks.split(",") if a.strip()]
    version = args.benchmark_version.strip()
    traces = []
    stats_by_attack = {}
    for atk in attacks:
        tr, st = build_agentdojo_dataset(
            suites, users_per_suite=args.users_per_suite, injections_per_suite=args.injections_per_suite,
            benchmark_version=version, attack=atk,
        )
        traces.extend(tr)
        stats_by_attack[atk] = st
    summary = dataset_summary(traces)
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    vtag = version.replace(".", "_")
    fname = f"agentdojo_{vtag}_traces.jsonl" if len(attacks) == 1 else f"agentdojo_{vtag}_traces_multiattack.jsonl"
    jsonl = export_jsonl(traces, out / fname)
    stats_payload = stats_by_attack[attacks[0]] if len(attacks) == 1 else {
        "attacks": attacks, "benchmark_version": version, "by_attack": stats_by_attack,
    }
    (out / f"agentdojo_{vtag}_build_stats.json").write_text(
        json.dumps({"data_note": DATA_NOTE, "summary": summary, "stats": stats_payload},
                   ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(json.dumps({"jsonl": str(jsonl), "n": len(traces), "summary": summary,
                      "n_skipped": {a: len(st["skipped"]) for a, st in stats_by_attack.items()}},
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
