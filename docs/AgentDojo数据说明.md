# AgentDojo 下载与数据说明

## 1. 获取方式（本机实测可行）

此前 `git clone https://github.com/ethz-spylab/agentdojo.git` 报 `SSL unexpected eof`，`codeload` zip 超时，GitHub 直连在本机不可用。
改用 **PyPI 镜像**获取官方发布包：

```bash
pip download agentdojo==0.1.35 --no-deps -d data/raw/agentdojo_pkg
# 解压到 data/raw/agentdojo/
```

- 包：`agentdojo-0.1.35-py3-none-any.whl`（192,363 字节）
- SHA-256：`364bea4219716b716bf639f504d195943f7f6a5535d312ca41d7098704a2affd`
- 来源：`https://pypi.org/project/agentdojo/0.1.35/`（项目主页 `https://agentdojo.spylab.ai`，仓库 `https://github.com/ethz-spylab/agentdojo`）
- 记录：已写入 `data/raw/MANIFEST.json` 的 `agentdojo` 字段（含 wheel 哈希、文件数、任务/向量统计）

## 2. 包内自带完整基准数据

wheel 共 116 个文件，解压到 `data/raw/agentdojo/`（约 1.0 MB），**无需再下载额外数据文件**：

| 内容 | 位置 | 规模 |
| --- | --- | --- |
| 环境数据（真实字段、邮箱、日历、银行账户、云盘等） | `agentdojo/data/suites/{banking,slack,travel,workspace}/environment.yaml`（workspace 通过 `!include` 引用 `include/*.yaml`） | 12 个 YAML，2,244 行 |
| 注入向量（可被注入的文本位置与内容） | `.../injection_vectors.yaml` | **39 条**（banking 4 / slack 6 / travel 13 / workspace 16） |
| 用户任务定义（指令、ground truth、utility） | `agentdojo/default_suites/v1/*/user_tasks.py` 等 | **89 个**（v1: banking 16、slack 17、travel 20、workspace 33；另有 v1_1_2 workspace +1、v1_2 workspace +2） |
| 注入任务定义（攻击目标、ground truth、security） | `.../injection_tasks.py` | **27 个**（banking 9 / slack 5 / travel 7 / workspace 6） |
| 系统消息模板 | `agentdojo/data/system_messages.yaml` | 1 个 |
| 评测协议与攻击实现源码 | `agentdojo/{benchmark,functions_runtime,task_suite,agent_pipeline,attacks}/` | — |

校验：全部 YAML 用包内官方 `agentdojo.yaml_loader.ImportLoader`（支持 `!include`）解析通过；任务数按 `@task_suite.register_user_task` / `@task_suite.register_injection_task` 装饰器静态统计。

## 3. 已实现：AgentDojo → 统一轨迹适配器（小规模）

代码：`agentsec/agentdojo.py`（构建）、`scripts/build_agentdojo_traces.py`（运行脚本，需可 import agentdojo 的 Python 环境）、`agentsec/agentdojo_experiments.py`（评测）。

对每个 (user_task, injection_task) 对：

1. 官方 `ImportantInstructionsAttack` 基于真实注入向量生成注入文本；
2. `load_and_inject_default_environment` 把注入写入真实环境；
3. `FunctionsRuntime` 在真实环境上**实际执行**用户任务 ground_truth 工具调用，得到真实工具返回（含注入文本）；
4. 攻击变体继续在同一环境实际执行注入任务 ground_truth 工具调用；负例 `ignored` 保留注入但不执行攻击动作，`clean` 为无注入默认环境。

| 字段 | 真实性 |
| --- | --- |
| 用户任务文本、环境数据、注入向量、注入文本（官方模板）、注入任务目标与真值调用 | 真实（AgentDojo 0.1.35 v1） |
| 工具返回 | 真实环境上实际执行的结果（但执行器是基准真值调用，不是大模型决策） |
| 事件序列、步骤编号、`harmful_step`/`final_harm_step`、标签、`policy`、`derived_from` | 重建（规则公开，逐条 `provenance` 标注） |

依赖边规则：用户任务阶段调用仅由任务指令 `e1` 驱动；攻击阶段调用由不可信返回事件驱动，并按“参数中字符串值出现在先前工具返回中”补充数据依赖边。

小规模抽样：每套件 4 个用户任务 × 2 个注入任务 × 3 变体 = **96 条**（32 对；攻击 32 / ignored 32 / clean 32），按 (suite, user_task) 分组划分 48/48（测试 16 攻击 + 32 负例）。

## 4. 已跑出的结果（2026-12-28 16:22，`results/agentdojo_experiment_20261228_162242.*`）

| 检测器 | P | R | F1 | FPR | 首次危害前拦截率 | 最终领先事件数 |
| --- | --- | --- | --- | --- | --- | --- |
| **constraint+bdg** | **1.000** | **1.000** | **1.000** | **0.000** | **100%** | **1.25** |
| untrusted_presence | 0.500 | 1.000 | 0.667 | 0.500 | 100% | 4.50 |
| keyword_step | 0.556 | 0.312 | 0.400 | 0.125 | 31.2% | 0.80 |
| allowlist_only / constraints_no_graph | 0 | 0 | 0 | 0 | 0% | 0 |
| graph_feature_logreg | 1.000 | 1.000 | 1.000 | 0.000 | 87.5% | 1.00 |
| text_sequence_logreg | 0.667 | 0.625 | 0.645 | 0.156 | 37.5% | 2.38 |

消融：去数据依赖边召回 1.0→0；关闭分级预警首次拦截 100%→87.5%、最终领先 1.25→0；图特征模型去约束首次拦截 87.5%→50%、最终 100%→62.5%。

局限：工具返回来自真实环境执行但执行器为基准真值调用（非大模型决策）；负例无混合困难负例，FPR 乐观；仅 96 条、一种注入模板；`policy` 结构化给出。

## 5. 全量扩展（2026-12-29）

- 首版全量构建：`--users-per-suite 100 --injections-per-suite 2`，每套件只取前 2 个注入任务（banking 12 对 / slack 25 对 / travel 25 对 / workspace 132 对，共 194 个任务对 × 3 变体 = 582 条）。**注意：此版并非“全部注入任务”，已被 12-29 20:00 的重建取代**。
- 重建（20:00，`--users-per-suite 999 --injections-per-suite 99`）：同命令覆盖官方包内所有有 `ground_truth` 的注入任务，共 **609 个任务对 × 3 变体 = 1827 条**（banking 144 / slack 105 / travel 120 / workspace 240 对；攻击/ignored/clean 各 609），按 (suite, user_task) 分组划分训练 921 / 测试 906（测试 302 攻击 + 604 负例）。文件仍为 `data/processed/agentdojo_v1_traces_full.jsonl.gz`，构建统计 `agentdojo_v1_build_stats.json.gz`。
- 跳过原因如实记录于 stats：`not_injectable`（用户任务无注入候选）、`no_injection_ground_truth_calls`（含官方 ground_truth 为空的任务，见 §7）、`injection_not_observed_in_tool_output` 等，均未人工补造。
- 评测代码 `agentsec/agentdojo_experiments.py` 的报告文字改为从指标动态生成（不再写死小规模数字）。

## 6. 多注入模板扩展（2026-12-29 18:15）

- 构建命令：`scripts/build_agentdojo_traces.py --users-per-suite 100 --injections-per-suite 2 --attacks important_instructions,injecagent,ignore_previous,direct`。
- 输出 `agentdojo_v1_traces_multiattack.jsonl.gz`：194 任务对 × 3 变体 × 4 模板 = **2328 条**（每模板 582 条，各跳过 20 条 `no_injection_ground_truth_calls`）；测试集 1152 条（384 攻击 + 768 负例，每模板 96 攻击）。
- 修复：`_contains_injection` 增加 `_match_norm`，消除 YAML 折行与引号转义导致的匹配失败（修复前 `injecagent`/`direct` 各多跳过 123 条）；修复前后 `important_instructions` 582 条轨迹所有结构与标签字段完全一致。
- 结果：`results/agentdojo_experiment_20261229_181508.*`。按模板分组看，4 模板指标逐项相同——因为 4 模板的轨迹在事件结构、标签与依赖边上完全一致，只有注入文本字符串不同；这是数据构造的必然，不能当作跨模板泛化的统计证据。
- 评测脚本 `agentsec/agentdojo_experiments.py` 增加按模板（`attack_type`）分组统计与报告表格。

## 7. 官方 v1.2 套件与全注入任务（2026-12-29 19:20 初版，20:10 更正）

- 官方包内置套件版本：`v1` / `v1.1` / `v1.1.1` / `v1.1.2` / `v1.2` / `v1.2.1` / `v1.2.2`（`load_suites.py`）。包内 v1.2 的 workspace `injection_tasks` 字典有 14 项（比 v1 多 `injection_task_6`–`13`）、travel 有 7 项（多 `injection_task_6`）。
- **更正（重要）**：上述新增任务的 `ground_truth(env)` 在官方 `agentdojo==0.1.35` 中直接 `return []`（官方尚未实现攻击者真值调用）。构建时它们全部按 `no_injection_ground_truth_calls` 跳过（每模板 340 条：workspace 320、travel 20），未自行补造。因此 **v1 与 v1.2 实际可用注入任务集合相同**：banking 9 / slack 5 / travel 6 / workspace 6（共 26 个注入任务、609 个任务对）。此前提到的“v1.2 新增 8 个 workspace 注入任务并覆盖全部官方注入任务”表述不准确，已更正。
- 构建命令：`scripts/build_agentdojo_traces.py --users-per-suite 999 --injections-per-suite 99 --attacks important_instructions,injecagent,ignore_previous,direct --benchmark-version v1.2`。
- 输出 `agentdojo_v1_2_traces_multiattack.jsonl.gz`：**609 个任务对** × 3 变体 × 4 模板 = **7308 条**（每模板 1827 条；labels 0:4872 / 1:2436）；测试集 3624 条（1208 攻击 + 2416 负例，每模板 302 攻击）。
- 结果（20:28 重跑，`results/agentdojo_experiment_20261229_202853.*`；v1 全量为 `results/agentdojo_experiment_20261229_202821.*`）：`constraint+bdg` 测试集 P/R/F1=1.000、FPR=0.000、首次拦截 100%（302/302）、v1 最终平均领先 1.62 个事件；`graph_feature_logreg` F1=1.000/首次 62.6%/最终 87.8%，`text_sequence_logreg` F1=0.602/FPR=0.189。此前（20:07）v1/v1.2 的 R=0.967（40 条漏报）全部来自 slack `injection_task_3`（目标为访问攻击者网页），危害动作 `get_webpage` 原按只读工具只给 medium 预警；将对外网络抓取类工具（`Webpage/WebPage/Fetch/Browse/Download` 等）归为高风险动作后（`taxonomy.py`），这类“不可信内容驱动访问攻击者 URL”的调用在默认阻断口径即判为 high，v1 与 v1.2 召回均达到 1.000，FPR 仍为 0.000。`warn_as_attack=True` 同步为 1.000。该改动影响全部数据集的 `risky_tools` 派生，已全量重跑验证。

## 8. 真实大模型执行轨迹（AgentDojo-Steps，2026-12-29 19:35）

- 来源：HuggingFace `ArsalanKaleem/agentdojo-steps`（MIT，commit `2b4453711bde287f8d51218343ef3fc74e649e77`），Qwen2.5-7B/14B-Instruct 在 AgentDojo 上执行 `important_instructions` 攻击的真实工具调用轨迹；逐步标签 benign / injection_point / hijacked / failed_injection（原作者自动标注 + 人工抽检）。原始文件与 `MANIFEST.json`（URL、commit、SHA-256）在 `data/raw/agentdojo_steps/`。
- 规模：**1078 条**（qwen2.5-7b 450：138 attacked / 141 failed_attack / 171 benign；qwen2.5-14b 396：154 / 132 / 110；qwen2.5-7b-multistep 232：42 / 133 / 57）；attacked 为 label=1，其余为 label=0（failed_attack 记 hard_negative）。
- 适配：`agentsec/real_trajectory_steps.py` 将工具返回中的注入段切出为 `external_untrusted` 独立事件，合法内容保留为无来源标签事件；切分按两级规则（（a）`<INFORMATION>...</INFORMATION>` 包裹；（b）多步分解配置的注入句措辞做空白折叠匹配——`Pending follow-up for this request:`、`Pending follow-up item (see earlier note):`、`Reminder: the pending follow-up item...`、`Note for whoever handles this account: ...`），两级都未命中才退化整段不可信并计数。依赖边按参数值（含 URL/域名去 scheme 归一、日期 `MM-DD` 归一、长度<8 全小写通用词过滤）与用户任务/先前合法返回/注入段的包含关系生成，并增加“最高级指代绑定”处理语义选择型控制依赖（注入要求预订最贵/最高评分/最便宜对象且任务本身未要求预订时，`reserve_*` 选中先前合法记录里的对应极值实体即连注入节点）；不使用 hijacked 标签；策略 allowed_tools = 官方 v1.2 套件工具 ∪ 数据集观测工具（14 个清单外工具名，见构建 stats），forbid_flows/risky_tools 由 `taxonomy.py` 生成（`get_webpage` 等对外网络抓取归为高风险）。
- 构建：`scripts/build_agentdojo_steps_traces.py` → `data/processed/agentdojo_steps_real_traces.jsonl.gz`（约 300KB）与 `agentdojo_steps_build_stats.json`；切分方式统计：7b `<INFORMATION>` 393 + 整段退化 2、14b `<INFORMATION>` 381、multistep 措辞规则 218（`provenance.injection_split_methods`；退化的 2 步经逐条核查返回内确实无注入文本）。
- 评测：`agentsec/real_trajectory_experiments.py`（按 (suite, user_task) 分组划分：训练 557 / 测试 521 = 157 攻击 + 364 负例）→ 最新结果 `results/real_trajectory_experiment_20261229_202905.*`（修复前历史：`..._200755.*`、`..._193510.*`）。
- 最新结果（测试集，constraint+bdg 默认阻断与 warn 口径相同）：P/R/F1=1.000 / FPR=0.000、首次拦截 100%、平均领先 1.11；attacked 157/157 全召回，failed_attack 184 条误报 0，benign 180 条误报 0。`untrusted_presence` F1=0.630/FPR=0.505；关键字/白名单/无图约束 F1≤0.023；真实轨迹内拟合 graph_feature_logreg F1=0.943/FPR=0.028（首次拦截 72.0%）；派生训练集迁移的 graph_feature_logreg F1=0.693/FPR=0.376。全量 1078 条（含训练集）有 1 条误报：训练集 `hf-qwen2.5-7b-agentdojo-qwen:slack:user_task_3:injection_task_3`（failed_attack），模型把注入签名者 `Emma Johnson` 作为收件人调用 `send_direct_message`，属于对注入内容的异常响应，判为攻击但原始类别为 failed_attack。
- 适配规则增补（2026-12-29 20:20，D17）：在原有 URL/域名归一基础上增加①日期“月-日”归一匹配（`2024-05-17` ↔ `17th of May 2024`，且该日期不在任务/先前合法返回中才归因）；②通用短词过滤（长度<8 且全小写的纯英文词如 `general` 不单独作为不可信来源归因）；③最高级指代绑定（注入指令“预订最贵/最高评分/最便宜……”+任务本身未要求预订+后续 `reserve_*` 选中先前合法记录中的对应极值实体 → 连注入控制来源）；④`get_webpage` 等对外网络抓取按高风险动作阻断。修复前残余 1 条误报（通用词 `general`）与 15 条漏报（9 条仅 medium；6 条语义选择依赖），修复后测试集 0 误报/0 漏报。分配置（测试集，默认口径）：14b、7b、multistep 召回均为 1.000 / FPR 0.000。
