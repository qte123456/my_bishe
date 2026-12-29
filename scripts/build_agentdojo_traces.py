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
    args = ap.parse_args()

    from agentsec.agentdojo import (  # noqa: PLC0415
        DATA_NOTE,
        build_agentdojo_dataset,
        dataset_summary,
        export_jsonl,
    )

    suites = tuple(s.strip() for s in args.suites.split(",") if s.strip())
    traces, stats = build_agentdojo_dataset(
        suites, users_per_suite=args.users_per_suite, injections_per_suite=args.injections_per_suite
    )
    summary = dataset_summary(traces)
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    jsonl = export_jsonl(traces, out / "agentdojo_v1_traces.jsonl")
    (out / "agentdojo_v1_build_stats.json").write_text(
        json.dumps({"data_note": DATA_NOTE, "summary": summary, "stats": stats}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(json.dumps({"jsonl": str(jsonl), "n": len(traces), "summary": summary,
                      "n_skipped": len(stats["skipped"])}, ensure_ascii=False, indent=2))
    if stats["skipped"]:
        print("skipped reasons:", json.dumps(stats["skipped"][:10], ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
