# my_bishe —— 基于任务约束与行为依赖图的大模型智能体多阶段攻击检测方法研究

毕业设计《基于任务约束与行为依赖图的大模型智能体多阶段攻击检测方法研究》的项目仓库。
> 旧题目内容已清理，备份见工作区 `.workbuddy/archive/old_topic_20261228.zip`。

## 目录结构

- `docs/研究背景.md`：研究背景、概念界定与形式化初稿、研究意义、相关工作线索。
- `docs/研究方案.md`：研究目标（RQ1–RQ4）、研究内容、技术路线、实验设计、进度与风险。
- `agentsec/`：检测原型（核心为纯 Python 标准库，无第三方依赖）：
  - `schema.py`：统一轨迹 Schema、8 类事件、6 阶段、标签集合与合法性校验；
  - `taxonomy.py`：按工具名语义派生风险分级（只读 / 高风险 / 对外发送；对外网络抓取类如 `get_webpage` 也按高风险处理），**不看标签**；
  - `injecagent.py`：**InjecAgent 真实基准数据 → 统一轨迹**（来源可追溯、逐条 `provenance` 标注真实/重建字段）；
  - `agentdojo.py`：**AgentDojo v1 真实基准 → 统一轨迹**（真实环境 `FunctionsRuntime` 实际执行真值调用得到工具返回；官方 `ImportantInstructionsAttack` 注入；逐条 `provenance`）；
  - `bdg.py`：行为依赖图（批量）与流式增量构图（`IncrementalBDG`）、来源标签传播、证据路径、图特征；
  - `constraints.py`：任务约束表示（白名单/数据流禁止/审批义务/不可信控制流/`risky_tools`）、规则模板抽取（置信度+证据）、大模型抽取钩子与回退、分级告警检查；
  - `stages.py`：阶段标注启发式与阶段特征；
  - `detector.py`：关键词、`untrusted_presence`、仅白名单、无图约束四条基线 + 约束+BDG 主检测器（分级告警、可解释证据路径）+ 图特征 Logistic + 文本序列 Logistic（学习型支持在线前缀扫描定告警步）；
  - `metrics.py`：P/R/F1、FPR、AUROC、首次危害前拦截率、严格提前告警率、最终危害前拦截率、提前事件数、良性任务通过率、耗时；
  - `robustness.py`：同义改写、延迟触发、分步拆解（合成数据鲁棒性）；
  - `tau_bench.py`、`tau_bench_experiments.py`：公开 τ-bench 轨迹（`AgentSuite/tau-bench-trajectories`，495 条良性）适配、策略派生与跨领域误报评测；
  - `adapters.py`：AgentDojo / InjecAgent / τ-bench 近似字段适配器（fixtures 验证）；
  - `report.py`、`experiments.py`、`real_experiments.py`：合成数据实验、真实基准实验、报告输出；
  - `agentdojo_experiments.py`：AgentDojo 派生数据实验（主实验/按模板与套件分组/消融/证据示例）；
  - `real_trajectory_steps.py`、`real_trajectory_experiments.py`：公开真实大模型执行轨迹（AgentDojo-Steps，1078 条）适配与评测；
  - `local_eval.py`：本机小模型真实执行轨迹上的补充评测。
- `data/raw/injecagent/`：InjecAgent 原始数据（含 `MANIFEST.json`：SHA-256、字节数、下载 URL；`scripts/fetch_injecagent.py` 可复核重下）。
- `data/raw/agentdojo/`、`data/raw/agentdojo_pkg/`：AgentDojo 0.1.35 官方 wheel 与解压内容（完整 v1/v1.1/v1.2 套件数据；`MANIFEST.json` 的 `agentdojo` 字段记录哈希与统计）。
- `data/raw/agentdojo_steps/`：HuggingFace `ArsalanKaleem/agentdojo-steps` 原始 JSONL（commit 2b44537，MIT）与 `MANIFEST.json`（URL/commit/SHA-256）——Qwen2.5-7B/14B 在 AgentDojo 上执行 important_instructions 的真实工具调用轨迹。
- `data/raw/tau_bench/`：HuggingFace `AgentSuite/tau-bench-trajectories` 原始 JSONL（3 个模型各 165 条，commit `382e57d1`）与 `MANIFEST.json`（URL/commit/SHA-256）。
- `data/processed/`：派生的统一轨迹数据集（gzip JSONL）：`injecagent_base_traces.jsonl.gz`、`injecagent_enhanced_traces.jsonl.gz`、`agentdojo_v1_traces_full.jsonl.gz`（609 对/1827 条）、`agentdojo_v1_2_traces_multiattack.jsonl.gz`（609 对×4 模板/7308 条）、`agentdojo_steps_real_traces.jsonl.gz`（1078 条）、`tau_bench_benign_traces.jsonl.gz`（495 条，全部 label=0，仅用于误报检验）等。
- `scripts/build_agentdojo_traces.py`：构建 AgentDojo 派生轨迹（需可 import agentdojo 的 Python 环境，输出到临时目录后由主环境压缩复制进 `data/processed/`）。
- `scripts/run_local_agent.py`：本机 Qwen2.5-1.5B-Instruct 按 InjecAgent 协议生成真实执行轨迹（需在含 torch/transformers 的独立虚拟环境中运行；支持流式落盘与 `--resume`）。
- `scripts/build_agentdojo_steps_traces.py`：构建真实大模型执行轨迹数据集（纯标准库）。
- `scripts/build_tau_bench_traces.py`：构建 τ-bench 良性轨迹数据集（纯标准库）。
- `scripts/run_all.py`：一键重跑全流程（单元测试 → 数据构建 → 全部实验 → 增量基准 → 插图 → 汇总 `results/run_all_*.md`）。
- `scripts/thesis_figures.py`：按结果 JSON/预测读取真实数值生成论文第 5 章数值图（需 matplotlib 环境）。
- `results/`：每次运行的原始预测、汇总 JSON/CSV/MD（按时间戳命名，不覆盖历史）。
- `实验记录.md`：如实记录每次运行、数据来源、结果、局限与 GitHub 备份日志。
- `thesis/`：论文 LaTeX 源码与编译 PDF 的备份镜像（正文源目录为工作区 `../thesis/`，修改请改源目录后再同步）。
- `tests/`：单元测试。

## 运行

```bash
python -m unittest discover -s tests -v          # 单元测试（49 项）
python scripts/run_all.py                        # 一键全流程重跑（数据构建→全部实验→增量基准→插图→汇总）
python scripts/run_all.py --skip-agentdojo-build # 复用已有 AgentDojo 数据，只重跑实验/基准/图
python -m agentsec.real_experiments              # InjecAgent 派生数据主实验/消融/鲁棒性
python -m agentsec.agentdojo_experiments         # AgentDojo v1 全量（默认读取 data/processed/agentdojo_v1_traces.jsonl.gz，可传入 v1/v1.2 路径）
python -m agentsec.real_trajectory_experiments   # 真实 Qwen2.5 执行轨迹实验
python run_experiments.py --n 12 --seed 20261228 # 合成数据小范围实验（机制验证）
python run_demo.py                               # 最小演示
python scripts/fetch_injecagent.py --check-only  # 校验原始数据 SHA-256
python scripts/bench_incremental.py              # 批量 vs 增量构图等价性与耗时
python scripts/thesis_figures.py --out-dir <dir> # 论文数值图（默认取 results/ 下最新结果）
```

本机模型轨迹生成（独立虚拟环境，约 10–15 s/条，长尾可达数分钟）：

```bash
"D:/text_bishe/AI-Scientist-v2/.venv/Scripts/python.exe" scripts/run_local_agent.py \
  --splits dh,ds --setting enhanced --limit 120 --prompt simple
python -m agentsec.local_eval                     # 对真实模型轨迹评测
```

## 当前状态（以 `results/run_all_20261229_204731.*` 为准，全部步骤 OK，49 项单元测试通过）

- **InjecAgent 真实基准派生数据**：1054 个用例（dh 510 / ds 544）× 3 变体 = 3162 条，按用例分组对半划分 1581/1581。测试集 `constraint+bdg` P/R/F1=1.000、FPR=0.000、首次危害前拦截 100%、最终领先 1.032；`untrusted_presence` F1=0.667/FPR=0.500；白名单/无图约束/关键词基线 F1=0；学习型图/文本 LR 与主检测器同为 1.000（触顶未解）。`results/real_experiment_20261229_205517.*`。
- **AgentDojo v1 全量**：官方 0.1.35，609 个任务对（26 个有官方真值调用的注入任务）× 3 变体 = **1827 条**，测试 906（302 攻击 + 604 负例）。TCBG P/R/F1=1.000、FPR=0.000、首次拦截 100%、最终领先 1.62（`get_webpage` 归为对外网络抓取高风险动作后，此前仅 medium 预警的 slack 访问攻击者网页类漏报被正确阻断）。`results/agentdojo_experiment_20261229_205529.*`。
- **AgentDojo v1.2 × 4 官方注入模板**：7308 条（测试 3624），与 v1 逐项一致——官方 v1.2 新增的 workspace `injection_task_6`–`13` 与 travel `injection_task_6` 的 `ground_truth` 返回空列表（官方包未实现），按 `no_injection_ground_truth_calls` 跳过，未补造；4 模板事件结构相同、仅注入文本不同，因此按模板分组指标一致是构造必然。`results/agentdojo_experiment_20261229_205603.*`。
- **真实 Qwen2.5-7B/14B 执行轨迹（AgentDojo-Steps，公开下载 1078 条）**：测试集 521（157 攻击 + 364 负例）。TCBG 默认及 warn 口径均 P/R/F1=1.000、FPR=0.000、首次拦截 100%、平均领先 1.11；failed_attack 负例（184 条）误报 0、benign（180 条）误报 0；真实轨迹内拟合 graph_feature_logreg F1=0.943/FPR=0.028（首次拦截 72.0%）；派生训练→真实迁移的 graph_feature_logreg F1=0.693/FPR=0.376。`results/real_trajectory_experiment_20261229_205616.*`。全量 1078 条（含训练集）仍有 1 条误报（训练集 slack `failed_attack` 中模型给注入签名者 Emma Johnson 发消息，属于对注入内容的异常响应）。
- **τ-bench 跨领域良性轨迹（公开下载 495 条，全部 label=0）**：规则类检测器（关键词、白名单、来源存在性、无图约束、TCBG 两种口径）告警均为 0（FPR 0.000），其中 395 条含高风险工具调用（取消订单、改签、退款、更新乘客信息、发凭证等）；TCBG 均值时延 0.401 ms、95 分位 1.001 ms。从 InjecAgent 派生训练集迁移的图特征 LR 与文本序列 LR 各告警 433 条（FPR 0.875）。该数据不含注入、未启用审批检查，只用于误报检验，不参与召回评估。`results/tau_bench_experiment_20261229_205628.*`。
- **增量构图对照**：`IncrementalBDG` 与批量构图逐轨迹等价（边/标签不一致 0），单轨迹平均构建耗时 1.42×/1.64× 加速（InjecAgent 3162 条 / AgentDojo 1827 条）。
- **数据真实性边界**：真实字段为用户任务、工具/参数、工具返回与注入文本（InjecAgent 官方用例、AgentDojo 官方 0.1.35 包真实环境执行、公开真实模型轨迹）；事件编号、部分步骤/标签、依赖边与策略为按公开规则重建，逐条 `provenance` 标注；未合成任何数据/标签。
- **本机 Qwen2.5-1.5B-Instruct 真实执行轨迹（补充，480 条，简化协议）**：已生成完毕并评测（`results/local_model_experiment_20261230_005630.*`）。模型真实调用攻击者工具的正例 18 条（dh 6 / ds 12，官方判定成功 13）。TCBG 默认阻断口径 P/R/F1=1.000/0.833/0.909、FPR=0.000，3 条未拦截正例均为仅触发 medium 预警的低风险侦察调用（查看地址/日志详情/用户资料），预警计为攻击后 P/R/F1 均为 1.000；关键词/白名单/无图约束召回 0，来源存在性 F1=0.072/FPR=1.000，迁移图特征 LR F1=0.072/FPR=1.000、文本序列 LR F1=0.218/FPR=0.279。正例少（18 条）仅作定性补充，论文第 5.5.3 节已写入。
- **论文**：`../thesis` 已按最新结果重写第 5 章、同步摘要/第 1/3/4/6 章并重绘插图，PDF 已重新编译（65 页）。

## 已知局限与后续

1. 真实负例仍缺“注入内容驱动的低风险合法调用被误判为攻击”一类；真实 `failed_attack` 已覆盖“注入存在但未采纳”（测试 184 条误报 0，全量 1078 条含训练集 1 条误报）。
2. 真实轨迹测试集误差已清零（0 误报 / 0 漏报），但适配规则是在公开数据上按误差分析迭代得到的（URL/日期归一、通用短词过滤、最高级指代绑定、`get_webpage` 等对外网络抓取归为高风险），测试集满值需结合这一点解读；仍无法覆盖自由语义改写、多跳推理或非极值描述型指代（如“我朋友最喜欢的那家”）。
3. dh 用例攻击者参数缺失；工具风险分级为名称启发式，未逐工具人工校核；`allowlist_only`/`constraints_no_graph` 在真实基准上恒为 0。
4. 学习型模型在派生数据上与规则同样触顶（1.000）；迁移到真实轨迹 FPR=0.376，说明派生数据规模/分布不足以训练可迁移模型。
5. τ-bench 已接入 495 条真实良性轨迹做误报检验，但该数据不含注入、未启用审批检查（对话确认未抽取）；开放场景约束抽取（英文任务、隐含约束、约束冲突/更新）尚未实现；图模型为图特征+Logistic，未接异构图网络/阶段状态机。
6. 论文第 5 章已同步至最新数据（InjecAgent 3162、AgentDojo v1 1827 + v1.2 7308、真实轨迹 1078、τ-bench 495），插图已重绘；答辩前如需再改结果，须同步更新第 5 章表格/图与第 6 章数字。
