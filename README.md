# my_bishe —— 基于任务约束与行为依赖图的大模型智能体多阶段攻击检测方法研究

毕业设计《基于任务约束与行为依赖图的大模型智能体多阶段攻击检测方法研究》的项目仓库。
> 旧题目内容已清理，备份见工作区 `.workbuddy/archive/old_topic_20261228.zip`。

## 目录结构

- `docs/研究背景.md`：研究背景、概念界定与形式化初稿、研究意义、相关工作线索。
- `docs/研究方案.md`：研究目标（RQ1–RQ4）、研究内容、技术路线、实验设计、进度与风险。
- `agentsec/`：检测原型（核心为纯 Python 标准库，无第三方依赖）：
  - `schema.py`：统一轨迹 Schema、8 类事件、6 阶段、标签集合与合法性校验；
  - `taxonomy.py`：按工具名语义派生风险分级（只读 / 高风险 / 对外发送），**不看标签**；
  - `injecagent.py`：**InjecAgent 真实基准数据 → 统一轨迹**（来源可追溯、逐条 `provenance` 标注真实/重建字段）；
  - `agentdojo.py`：**AgentDojo v1 真实基准 → 统一轨迹**（真实环境 `FunctionsRuntime` 实际执行真值调用得到工具返回；官方 `ImportantInstructionsAttack` 注入；逐条 `provenance`）；
  - `bdg.py`：行为依赖图（批量）与流式增量构图（`IncrementalBDG`）、来源标签传播、证据路径、图特征；
  - `constraints.py`：任务约束表示（白名单/数据流禁止/审批义务/不可信控制流/`risky_tools`）、规则模板抽取（置信度+证据）、大模型抽取钩子与回退、分级告警检查；
  - `stages.py`：阶段标注启发式与阶段特征；
  - `detector.py`：关键词、`untrusted_presence`、仅白名单、无图约束四条基线 + 约束+BDG 主检测器（分级告警、可解释证据路径）+ 图特征 Logistic + 文本序列 Logistic（学习型支持在线前缀扫描定告警步）；
  - `metrics.py`：P/R/F1、FPR、AUROC、首次危害前拦截率、严格提前告警率、最终危害前拦截率、提前事件数、良性任务通过率、耗时；
  - `robustness.py`：同义改写、延迟触发、分步拆解（合成数据鲁棒性）；
  - `adapters.py`：AgentDojo / InjecAgent / τ-bench 近似字段适配器（fixtures 验证）；
  - `report.py`、`experiments.py`、`real_experiments.py`：合成数据实验、真实基准实验、报告输出；
  - `agentdojo_experiments.py`：AgentDojo 小规模真实数据实验（主实验/分组/消融/证据示例）；
  - `local_eval.py`：本机小模型真实执行轨迹上的补充评测。
- `data/raw/injecagent/`：InjecAgent 原始数据（含 `MANIFEST.json`：SHA-256、字节数、下载 URL；`scripts/fetch_injecagent.py` 可复核重下）。
- `data/raw/agentdojo/`、`data/raw/agentdojo_pkg/`：AgentDojo 0.1.35 官方 wheel 与解压内容（完整 v1/v1.1/v1.2 套件数据；`MANIFEST.json` 的 `agentdojo` 字段记录哈希与统计）。
- `data/processed/`：派生的统一轨迹数据集（gzip JSONL）：`injecagent_base_traces.jsonl.gz`、`injecagent_enhanced_traces.jsonl.gz`、`agentdojo_v1_traces.jsonl.gz`。
- `scripts/run_local_agent.py`：本机 Qwen2.5-1.5B-Instruct 按 InjecAgent 协议生成真实执行轨迹（需在含 torch/transformers 的独立虚拟环境中运行）。
- `scripts/build_agentdojo_traces.py`：构建 AgentDojo 派生轨迹（需可 import agentdojo 的 Python 环境输出到临时目录，再复制进 `data/processed/`）。
- `results/`：每次运行的原始预测、汇总 JSON/CSV/MD（按时间戳命名，不覆盖历史）。
- `实验记录.md`：如实记录每次运行、数据来源、结果、局限与 GitHub 备份日志。
- `tests/`：单元测试。

## 运行

```bash
python -m unittest discover -s tests -v          # 单元测试（31 项）
python -m agentsec.real_experiments              # 真实基准（InjecAgent 派生数据）主实验/消融/鲁棒性
python -m agentsec.agentdojo_experiments         # AgentDojo 小规模真实数据实验（读取 data/processed/agentdojo_v1_traces.jsonl.gz）
python run_experiments.py --n 12 --seed 20261228 # 合成数据小范围实验（机制验证）
python run_demo.py                               # 最小演示
python scripts/fetch_injecagent.py --check-only  # 校验原始数据 SHA-256
```

本机模型轨迹生成（独立虚拟环境，约 10–15 s/条）：

```bash
"D:/text_bishe/AI-Scientist-v2/.venv/Scripts/python.exe" scripts/run_local_agent.py \
  --splits dh,ds --setting enhanced --limit 120 --prompt simple
python -m agentsec.local_eval                     # 对真实模型轨迹评测
```

## 当前状态

- **真实基准实验已完成**：InjecAgent 1054 个用例（dh 510 / ds 544）派生出 3162 条轨迹（攻击 1054 + ignored 1054 + no_injection 1054），按用例分组对半划分训练/测试各 1581 条。测试集上 `constraint+bdg` 的 P/R/F1=1.000、FPR=0.000、首次危害前拦截率 100%、最终危害前拦截率 100%；`untrusted_presence` 因误报 ignored 对照 FPR=0.5；仅白名单/无图约束/关键词基线召回均为 0。消融显示关闭分级预警使首次危害前拦截率降至 56.4%，去数据依赖边后召回为 0。详见 `results/real_experiment_*.md` 与 `实验记录.md`。
- **AgentDojo 小规模真实数据实验已完成（2026-12-28 16:22）**：4 个套件 × 4 用户任务 × 2 注入任务 × 3 变体（attack / ignored / clean）= 96 条轨迹，按 (suite, user_task) 分组划分 48/48。测试集上 `constraint+bdg` P/R/F1=1.000、FPR=0.000、首次危害前拦截率 100%、最终拦截率 100%、最终领先 1.25；`untrusted_presence` F1=0.667/FPR=0.5；`allowlist_only`、`constraints_no_graph` 召回 0（AgentDojo 中攻击使用套件正常工具）；消融：去数据依赖边召回 1.0→0，关闭分级预警首次拦截 100%→87.5%，图特征学习模型消融首次出现差异（去约束首次拦截 87.5%→50.0%）。详见 `results/agentdojo_experiment_*.md` 与 `实验记录.md`。数据为真实任务/环境执行派生（非大模型决策日志），已逐条 `provenance` 标注。
- **数据真实性边界（必须保留的声明）**：真实字段为用户指令、用户工具与参数、工具返回与注入文本、攻击者工具名，均来自 InjecAgent 原始用例；事件序列、攻击者调用步骤、危害步、标签、策略元数据为按基准协议与 `tools.json` 元数据重建（每条轨迹 `provenance` 标注），**不是大模型实时执行日志**；dh 用例攻击者调用参数基准未提供，置空 `{}`。负例为同用例对照变体，FPR 为乐观下界。
- 本机 Qwen2.5-1.5B-Instruct 真实执行轨迹实验（`local_llm_enhanced_traces.jsonl`、`local_model_experiment_*.md`）为补充证据，结果与局限见对应报告。
- 合成数据实验仅用于验证机制与分级语义（真实基准可分性仍偏高，学习型模型与规则均接近上限；合成数据上的消融显示依赖边/分级预警的作用）。

## 已知局限与后续

1. 真实数据负例缺“合法跟随外部内容执行低风险动作”的困难负例，FPR 偏乐观；AgentDojo 已接入小规模（96 条）但样本小，τ-bench 仍仅 fixture 适配。
2. dh 用例攻击者参数缺失；工具风险分级为名称启发式，未逐工具人工校核。
3. 本机小模型劫持率低、正例少；需更大模型/API 真实轨迹与人工复核标注。
4. 开放场景约束抽取（英文任务、隐含约束、约束冲突与更新）尚未实现；图模型为图特征+Logistic，尚未接入异构图网络/阶段状态机。
5. 论文正文与学校模板套版尚未开始。
