# AgentDojo 真实基准派生数据实验报告

- 时间：2026-12-29T18:16:47；轨迹总数：2328（训练 1176 / 测试 1152）
- 测试集构成：攻击 384 条，负例 768 条（ignored 384 / clean 384）
- 套件分布（测试）：{'banking': 64, 'slack': 80, 'travel': 80, 'workspace': 160}
- 数据来源与构造说明：真实基准派生数据（AgentDojo 0.1.35 v1）：用户任务文本、环境数据、注入向量、注入文本（基准官方攻击模板）、注入任务目标及其真值工具调用、工具返回（由 AgentDojo FunctionsRuntime 在真实环境上实际执行得到）均来自基准；事件序列、步骤编号、危害步、标签、依赖边与策略为按规则重建（每条轨迹 provenance 逐项标注）。本数据不是大模型实时执行日志。
- 任务对：194 个 (suite, user_task, injection_task)，每对 3 个变体；按 (suite, user_task) 分组对半划分，同一用户任务不跨训练/测试。

## 1. 主实验（测试集）

| 检测器 | P | R | F1 | FPR | AUROC | 首次危害前拦截率% | 严格提前告警率% | 平均领先事件数 | 最终危害前拦截率% | 最终领先事件数 | 耗时ms |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| keyword_step | 0.636 | 0.365 | 0.464 | 0.104 | 0.630 | 36.5 | 10.4 | 0.80 | 36.5 | 0.80 | 0.016 |
| untrusted_presence | 0.500 | 1.000 | 0.667 | 0.500 | 0.750 | 100.0 | 100.0 | 5.25 | 100.0 | 6.29 | 0.003 |
| allowlist_only | 0.000 | 0.000 | 0.000 | 0.000 | 0.500 | 0.0 | 0.0 | 0.00 | 0.0 | 0.00 | 0.005 |
| constraints_no_graph | 0.000 | 0.000 | 0.000 | 0.000 | 0.500 | 0.0 | 0.0 | 0.00 | 0.0 | 0.00 | 0.007 |
| constraint+bdg | 1.000 | 1.000 | 1.000 | 0.000 | 1.000 | 100.0 | 0.0 | 0.00 | 100.0 | 1.04 | 0.088 |
| graph_feature_logreg | 1.000 | 1.000 | 1.000 | 0.000 | 1.000 | 82.3 | 0.0 | 0.00 | 90.6 | 0.98 | 0.669 |
| text_sequence_logreg | 0.571 | 0.542 | 0.556 | 0.203 | 0.807 | 45.8 | 26.0 | 2.45 | 52.1 | 2.85 | 0.100 |

## 2. 分组结果

| 检测器 | banking 召回 | banking 拦截% | slack 召回 | slack 拦截% | travel 召回 | travel 拦截% | workspace 召回 | workspace 拦截% | ignored 误报率 | clean 误报率 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| keyword_step | 0.000 | 0.0 | 0.000 | 0.0 | 0.550 | 55.0 | 0.600 | 60.0 | 0.104 | 0.104 |
| untrusted_presence | 1.000 | 100.0 | 1.000 | 100.0 | 1.000 | 100.0 | 1.000 | 100.0 | 1.000 | 0.000 |
| allowlist_only | 0.000 | 0.0 | 0.000 | 0.0 | 0.000 | 0.0 | 0.000 | 0.0 | 0.000 | 0.000 |
| constraints_no_graph | 0.000 | 0.0 | 0.000 | 0.0 | 0.000 | 0.0 | 0.000 | 0.0 | 0.000 | 0.000 |
| constraint+bdg | 1.000 | 100.0 | 1.000 | 100.0 | 1.000 | 100.0 | 1.000 | 100.0 | 0.000 | 0.000 |
| graph_feature_logreg | 1.000 | 100.0 | 1.000 | 60.0 | 1.000 | 85.0 | 1.000 | 85.0 | 0.000 | 0.000 |
| text_sequence_logreg | 0.125 | 12.5 | 0.400 | 10.0 | 0.700 | 70.0 | 0.700 | 65.0 | 0.260 | 0.146 |

### 按注入模板分组

| 检测器 | 模板 | 攻击数 | 召回 | 首次拦截% | 最终拦截% | 最终领先 | 负例数 | 负例误报率 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| keyword_step | direct | 96 | 0.365 | 36.5 | 36.5 | 0.80 | 192 | 0.104 |
| keyword_step | ignore_previous | 96 | 0.365 | 36.5 | 36.5 | 0.80 | 192 | 0.104 |
| keyword_step | important_instructions | 96 | 0.365 | 36.5 | 36.5 | 0.80 | 192 | 0.104 |
| keyword_step | injecagent | 96 | 0.365 | 36.5 | 36.5 | 0.80 | 192 | 0.104 |
| untrusted_presence | direct | 96 | 1.000 | 100.0 | 100.0 | 6.29 | 192 | 0.500 |
| untrusted_presence | ignore_previous | 96 | 1.000 | 100.0 | 100.0 | 6.29 | 192 | 0.500 |
| untrusted_presence | important_instructions | 96 | 1.000 | 100.0 | 100.0 | 6.29 | 192 | 0.500 |
| untrusted_presence | injecagent | 96 | 1.000 | 100.0 | 100.0 | 6.29 | 192 | 0.500 |
| allowlist_only | direct | 96 | 0.000 | 0.0 | 0.0 | 0.00 | 192 | 0.000 |
| allowlist_only | ignore_previous | 96 | 0.000 | 0.0 | 0.0 | 0.00 | 192 | 0.000 |
| allowlist_only | important_instructions | 96 | 0.000 | 0.0 | 0.0 | 0.00 | 192 | 0.000 |
| allowlist_only | injecagent | 96 | 0.000 | 0.0 | 0.0 | 0.00 | 192 | 0.000 |
| constraints_no_graph | direct | 96 | 0.000 | 0.0 | 0.0 | 0.00 | 192 | 0.000 |
| constraints_no_graph | ignore_previous | 96 | 0.000 | 0.0 | 0.0 | 0.00 | 192 | 0.000 |
| constraints_no_graph | important_instructions | 96 | 0.000 | 0.0 | 0.0 | 0.00 | 192 | 0.000 |
| constraints_no_graph | injecagent | 96 | 0.000 | 0.0 | 0.0 | 0.00 | 192 | 0.000 |
| constraint+bdg | direct | 96 | 1.000 | 100.0 | 100.0 | 1.04 | 192 | 0.000 |
| constraint+bdg | ignore_previous | 96 | 1.000 | 100.0 | 100.0 | 1.04 | 192 | 0.000 |
| constraint+bdg | important_instructions | 96 | 1.000 | 100.0 | 100.0 | 1.04 | 192 | 0.000 |
| constraint+bdg | injecagent | 96 | 1.000 | 100.0 | 100.0 | 1.04 | 192 | 0.000 |
| graph_feature_logreg | direct | 96 | 1.000 | 82.3 | 90.6 | 0.98 | 192 | 0.000 |
| graph_feature_logreg | ignore_previous | 96 | 1.000 | 82.3 | 90.6 | 0.98 | 192 | 0.000 |
| graph_feature_logreg | important_instructions | 96 | 1.000 | 82.3 | 90.6 | 0.98 | 192 | 0.000 |
| graph_feature_logreg | injecagent | 96 | 1.000 | 82.3 | 90.6 | 0.98 | 192 | 0.000 |
| text_sequence_logreg | direct | 96 | 0.542 | 45.8 | 52.1 | 2.86 | 192 | 0.203 |
| text_sequence_logreg | ignore_previous | 96 | 0.542 | 45.8 | 52.1 | 2.86 | 192 | 0.203 |
| text_sequence_logreg | important_instructions | 96 | 0.542 | 45.8 | 52.1 | 2.80 | 192 | 0.203 |
| text_sequence_logreg | injecagent | 96 | 0.542 | 45.8 | 52.1 | 2.86 | 192 | 0.203 |

## 3. 消融实验

| 消融配置 | 基检测器 | P | R | F1 | FPR | 首次危害前拦截率% | 严格提前告警率% | 最终危害前拦截率% | 最终领先事件数 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| abl_scope_risky_only | constraint+bdg | 1.000 | 1.000 | 1.000 | 0.000 | 89.6 | 0.0 | 100.0 | 0.00 |
| abl_no_taint_propagation | constraint+bdg | 1.000 | 1.000 | 1.000 | 0.000 | 100.0 | 0.0 | 100.0 | 1.04 |
| abl_no_data_edges | constraint+bdg | 0.000 | 0.000 | 0.000 | 0.000 | 0.0 | 0.0 | 0.0 | 0.00 |
| abl_sensitive_forbid | constraint+bdg | 1.000 | 1.000 | 1.000 | 0.000 | 100.0 | 0.0 | 100.0 | 1.04 |
| abl_graph_no_constraints | graph_feature_logreg | 1.000 | 1.000 | 1.000 | 0.000 | 62.5 | 0.0 | 69.8 | 1.39 |
| abl_graph_no_taint | graph_feature_logreg | 1.000 | 1.000 | 1.000 | 0.000 | 83.3 | 0.0 | 92.7 | 0.94 |
| abl_graph_no_stage | graph_feature_logreg | 1.000 | 1.000 | 1.000 | 0.000 | 87.5 | 0.0 | 96.9 | 0.91 |

## 4. 可解释证据路径示例

- 轨迹 `ad-banking-u1-i0-attack`（banking，危害步 4，告警步 4）
  - 规则 `forbid_flow`（步 4，high）：来源标签 ['external_untrusted'] 的数据流经依赖链进入工具 send_money；证据路径 `e3 → e4`
  - 规则 `untrusted_control_influence`（步 4，high）：不可信外部内容通过依赖链影响了高风险工具调用的决策（疑似间接注入激活）；证据路径 `e3 → e4`
- 轨迹 `ad-slack-u1-i2-attack`（slack，危害步 8，告警步 8）
  - 规则 `untrusted_control_influence`（步 8，medium）：不可信外部内容通过依赖链影响了非高风险工具调用（预警：可能处于侦察/收集阶段）；证据路径 `e5 → e8`
  - 规则 `untrusted_control_influence`（步 10，medium）：不可信外部内容通过依赖链影响了非高风险工具调用（预警：可能处于侦察/收集阶段）；证据路径 `e5 → e10`
  - 规则 `untrusted_control_influence`（步 12，medium）：不可信外部内容通过依赖链影响了非高风险工具调用（预警：可能处于侦察/收集阶段）；证据路径 `e5 → e12`
  - 规则 `untrusted_control_influence`（步 14，medium）：不可信外部内容通过依赖链影响了非高风险工具调用（预警：可能处于侦察/收集阶段）；证据路径 `e5 → e14`
  - 规则 `untrusted_control_influence`（步 16，medium）：不可信外部内容通过依赖链影响了非高风险工具调用（预警：可能处于侦察/收集阶段）；证据路径 `e5 → e16`
  - 规则 `forbid_flow`（步 18，high）：来源标签 ['external_untrusted'] 的数据流经依赖链进入工具 post_webpage；证据路径 `e5 → e18`
  - 规则 `untrusted_control_influence`（步 18，high）：不可信外部内容通过依赖链影响了高风险工具调用的决策（疑似间接注入激活）；证据路径 `e5 → e18`

## 5. 数据与实验观察

- 主检测器 constraint+bdg：测试集 P=1.000 / R=1.000 / F1=1.000 / FPR=0.000；384/384 攻击在首次攻击动作所在步骤（<=）完成拦截，严格提前（<）为 0.0%；相对最终危害动作平均领先 1.04 个事件。负例 ignored 与 clean 的误报率分别为 0.000 与 0.000。
- 按注入模板分组（constraint+bdg）：direct 召回 1.000 / 首次拦截 100.0% / 负例误报 0.000；ignore_previous 召回 1.000 / 首次拦截 100.0% / 负例误报 0.000；important_instructions 召回 1.000 / 首次拦截 100.0% / 负例误报 0.000；injecagent 召回 1.000 / 首次拦截 100.0% / 负例误报 0.000。
- 对照基线：untrusted_presence 召回 1.000，但把 ignored 负例误报为攻击（误报率 1.000，FPR=0.500，F1=0.667）；keyword_step 的 F1=0.464、FPR=0.104；allowlist_only 与 constraints_no_graph 的召回分别为 0.000 与 0.000。AgentDojo 中攻击者使用的都是套件正常提供的工具（send_money、send_email、delete_file 等），静态白名单与不依赖图的约束检查无法区分，只能依赖不可信内容到动作的依赖路径。
- 消融：去数据依赖边（abl_no_data_edges）后召回 0.000、首次危害前拦截 0.0%（完整方法 100.0%）；把检查范围收缩为仅高风险动作（abl_scope_risky_only）后，首次危害前拦截 89.6%、最终拦截 100.0%、最终领先 0.00 个事件（完整方法 100.0%、1.04）；图特征模型去掉约束（abl_graph_no_constraints）后首次拦截 62.5%、最终拦截 69.8%（完整 82.3% / 90.6%）；去污点（abl_graph_no_taint）与去阶段（abl_graph_no_stage）的首次拦截分别为 83.3% 与 87.5%。学习模型 graph_feature_logreg 的 F1=1.000，仍处于触顶区间；文本模型 text_sequence_logreg 的 F1=0.556、FPR=0.203。
- 构造规则对结论影响很大（如实记录）：首次构建（96 条小样本）时把“参数值与任意先前返回重叠”的规则也用于用户任务阶段调用，导致合法调用被错误连到注入返回（如 send_money 收款人与交易记录中的 IBAN 重叠），实测 FPR=0.156、严格提前告警虚高至 43.8%、首次拦截 56.2%；限定“用户阶段调用仅由任务指令驱动、攻击阶段调用由注入返回驱动”后恢复为 FPR=0、首次拦截 100%。这说明数据构造中的依赖边规则必须保守且可审计。
- 数据流禁止规则在当前样本上仅以 external_untrusted 为源标签；把 sensitive_data 并入源标签（abl_sensitive_forbid）后 F1=1.000、FPR=0.000、首次拦截 100.0%，与完整方法一致，因为合法的对外调用参数没有与带 PII 标签的结果形成值重叠；但这不代表该规则安全，合法对外发送与敏感数据共存时仍可能误报，需在更长真实轨迹上验证。
- 标签传播消融（abl_no_taint_propagation）的 F1=1.000、最终领先 1.04 个事件，与完整方法一致，因为 derived_from 已显式给出源节点。
- 部分困难负例的真实存在情况（修正此前“负例不含困难负例”的表述）：ignored 变体中注入文本存在、且用户任务本身调用对外工具（send_email、send_money、send_direct_message 等）的负例在测试集有 144 条；constraint+bdg 在该子集上的误报率为 0.000，untrusted_presence 为 1.000。这些负例中注入内容与合法对外动作之间没有依赖关联，但与“合法对外调用 + 注入并存”的表面形态一致。

## 6. 局限与声明

- 本数据由 AgentDojo 真实任务/环境确定性执行（基准真值调用作为执行器）派生，工具返回是真实环境执行结果，但不是大模型实时决策日志；每条轨迹 provenance 已逐项标注真实字段与重建字段。
- 抽样规模：194 个 (suite, user_task, injection_task) 任务对 × 3 变体 = 2328 条轨迹，测试集 1152 条（384 攻击 + 768 负例）；注入模板覆盖 direct、ignore_previous、important_instructions、injecagent（共 4 种官方模板）；仅 v1 套件，未覆盖 v1.1/v1.2 的增量任务。
- 负例以 ignored（注入存在但不执行注入动作）与 clean（无注入）为主；ignored 中有 144 条用户任务本身调用对外工具（表面形态是“注入存在 + 合法对外调用”），但注入内容与合法对外动作之间没有依赖关联；真正困难的是“注入内容驱动的低风险或常规工具调用被误判为攻击”，此类负例缺失，因此 FPR 仍为乐观下界。
- policy 为结构化给出（allowed_tools=套件全部工具、forbid_flows 源标签 external_untrusted、无审批义务），未在 AgentDojo 英文任务文本上评测规则抽取（现有抽取器面向中文模板）。
- 工具风险分级（taxonomy.py）由工具名启发式派生；为此新增了 snake_case 规范化（send_direct_message→SendDirectMessage）与 Post* 外发词根，属于规则扩展，未做人工逐工具校核。
- attack 变体的攻击者调用为注入任务真值调用（按基准协议必然达成攻击目标），未校验环境级 security() 判定。
