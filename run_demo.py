#!/usr/bin/env python3
"""多阶段攻击检测原型入口：python run_demo.py"""

import json

from agentsec.demo import run_demo

if __name__ == "__main__":
    res = run_demo()
    print(json.dumps({
        "n_traces": res["n_traces"], "n_train": res["n_train"], "n_test": res["n_test"],
        "results": res["results"], "paths": res["paths"],
    }, ensure_ascii=False, indent=2))
