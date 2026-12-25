---
id: code-analysis-sast-fortify-custom-taint-rules
title: Fortify 自定义 C/C++ 污点规则：DataflowSource/Sink/Cleanse/Passthrough 与 CharacterizationRule 结构树建模
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: fortify-custom-taint-rules
tags:
- sast
- fortify
- cpp
- taint
- dataflow
- structural-rule
- command-injection
cve: []
severity: info
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V937
  verified_at: '2026-11-17T23:52:45+08:00'
  notes: 已对照原文全文及13张图核对：RulePack结构、DataflowSource/Sink/Cleanse/Passthrough四条规则XML与RuleID、CharacterizationRule(TaintSource/TaintSink)及结构树示例均与原文一致；未复跑Fortify，规则实测效果依赖原文截图（图07/08/11可证）
url: /docs/code-analysis/static/sast/code-analysis-sast-fortify-custom-taint-rules/
draft: false
kb_aliases:
- Fortify 自定义规则
- Fortify SCA
- sourceanalyzer
- DataflowSourceRule
- DataflowSinkRule
- DataflowCleanseRule
- DataflowPassthroughRule
- CharacterizationRule
- StructuralRule
---

## 一句话结论

Fortify SCA 对 C/C++ 先真实编译建模型、再加载 XML 规则扫描；用 DataflowSourceRule 把外部输入函数返回值标为污点、DataflowSinkRule 把 `system` 第 0 参标为 sink、DataflowCleanseRule 把净化函数标为清洗点、DataflowPassthroughRule 为 `custom_memcpy` 这类无内建模型的函数补污点传播，就能检出并收敛 `get_user_input_str → system` 命令注入；同样的污点概念也可用 CharacterizationRule + StructuralRule 直接在语法结构树上按节点属性匹配并打 TaintSource/TaintSink 标记。

## 原理

- **两阶段工作模式**：`sourceanalyzer -b <id> <编译命令>` 先驱动真实编译器分析源码，把 AST、数据流等信息写入该 build id 的中间模型；`sourceanalyzer -b <id> -scan -f out.fpr` 再加载规则对模型做查询，输出 `.fpr` 由 Audit Workbench 可视化分析。因此目标代码必须能在分析机上完成编译，构建不完整会直接漏报。
- **规则包结构**：规则是 XML，`RulePack → Rules → RuleDefinitions`，每条规则一个节点，`RuleID` 全局唯一；`FunctionIdentifier/FunctionName` 按函数名匹配（`Value` 精确、`Pattern` 模式），是 source/sink/cleanse 规则的共同锚点。
- **污点源**：`DataflowSourceRule` 的 `OutArguments` 取 `return` 表示函数返回值是污点，取数字 `n` 表示第 n 个参数被写污（从 0 计）。这等于告诉数据流引擎"这个函数的产出不可信"，后续赋值/传递都会继续携带污点。
- **污点汇**：`DataflowSinkRule` 的 `Sink/InArguments=0` 表示第 0 个参数是危险位置，`VulnCategory`/`DefaultSeverity` 决定告警分类与等级。source 与 sink 之间存在数据流即命中。
- **误报来源与清洗规则**：若 `clean_data(xx)` 校验失败才走到 `system`，路径依然连通，工具会报；`DataflowCleanseRule` 用 `OutArguments=0` 声明调用后第 0 参不再是污点，路径经过该调用即被截断，误报消失。
- **漏报来源与透传规则**：`custom_memcpy(tmp, user, len)` 是未建模函数，数据流引擎不知道污点从第 1 参流向第 0 参，链断开导致漏报。`DataflowPassthroughRule` 用 `InArguments=1`、`OutArguments=0` 声明参数间传播，等价于手工补一条污点边（与 CodeQL 的 AdditionalTaintStep、Joern 的跨函数建模是同类思想）。
- **CharacterizationRule / StructuralRule（另一套等价表达）**：分析阶段会把代码元素（类、字段、函数、语句、表达式）组装成 structural tree；`StructuralRule` 用类 Datalog 的声明式语法按节点属性匹配，如 `Field field: field.name == "f" and field.enclosingClass is [Class class: class.name == "C"]`，`:` 声明单节点变量、`[...]` 声明集合/关联变量，`and/or` 组合条件。`CharacterizationRule` 的 `StructuralMatch` 用这套语法选中代码元素，`Definition` 里调用 `TaintSource(fc, {+PRIVATE})`、`TaintSink(e, [PRIVATE])`、`TaintTransfer`、`TaintCleanse`、`TaintEntrypoint` 等 API 打污点标记；`StructuralMatch` 里声明的变量在 `Definition` 中全部可见。它是 Dataflow 规则概念的超集：Dataflow 规则只能围绕函数调用建模，Characterization 可对任意表达式/语句结构打标（例如把 `system` 的 `fc.arguments[0]` 表达式节点直接设为 sink）。
- **调试支撑**：`-Ddebug.dump-structural-tree` 在扫描时把 structural tree 打印到 stderr，可依据真实节点结构写 `StructuralRule`；实现类在 `com.fortify.sca.nst.nodes` 包中，可据此查阅节点可访问的属性与方法。

## 触发条件

- 已安装 Fortify SCA（文章使用 Linux 19.2.1 做分析、Windows 20.1.1 的 Audit Workbench 看结果；命令行模式可全在 Linux 完成）。
- 目标 C/C++ 源码能在分析机上完整编译（Fortify 需要调用编译器，缺依赖/宏配置会分析失败）。
- 审计者知道项目的输入函数（如 `get_user_input_str`）、危险函数（`system`/`popen` 等）、净化函数与自定义内存/字符串 wrapper 的名称或匹配模式。
- 需要写规则时最好有源码级调试环境（如 `-Ddebug.dump-structural-tree`）核对结构树。

## 利用步骤

1. 编译分析：`sourceanalyzer -b fortify-example make`，`-b` 指定本次分析 id，之后跟真实构建命令。
2. 按项目输入/危险函数编写规则 XML：source（`DataflowSourceRule` 或 CharacterizationRule 的 TaintSource）、sink（`DataflowSinkRule` 或 TaintSink）；先不加载默认规则，避免噪声干扰。
3. 扫描：`sourceanalyzer -rules system.xml -b fortify-example -scan -f fortify-example.fpr -no-default-rules`。
4. 打开 `.fpr`（`auditworkbench`），在 Analysis Trace 中核对每条告警的数据流路径，确认告警来自自定义 RuleID。
5. 迭代收敛：对净化函数加 `DataflowCleanseRule` 消误报；对 wrapper/拷贝函数加 `DataflowPassthroughRule` 补漏报；需要按语法结构而非函数调用建模时改用 CharacterizationRule，配合 `-Ddebug.dump-structural-tree` 编写 `StructuralMatch`。
6. 稳定后把规则文件纳入版本管理，接入日常审计/CI 扫描。

## PoC

最小可用的四个 Dataflow 规则（同一 RulePack 内并列，RuleID 任意唯一 GUID）：

```xml
<DataflowSourceRule formatVersion="3.2" language="cpp">
  <RuleID>AEFA1FBF-3137-4DD8-A65F-774350C97427</RuleID>
  <FunctionIdentifier><FunctionName><Value>get_user_input_str</Value></FunctionName></FunctionIdentifier>
  <OutArguments>return</OutArguments>
</DataflowSourceRule>

<DataflowSinkRule formatVersion="3.2" language="cpp">
  <RuleID>AA212456-92CD-48E0-A5D5-E74CC26ADDF</RuleID>
  <VulnCategory>Command Injection</VulnCategory>
  <DefaultSeverity>4.0</DefaultSeverity>
  <Sink><InArguments>0</InArguments></Sink>
  <FunctionIdentifier><FunctionName><Value>system</Value></FunctionName></FunctionIdentifier>
</DataflowSinkRule>

<DataflowCleanseRule formatVersion="3.2" language="cpp">
  <RuleID>3EC057A4-AE7A-42C4-BAA0-3ACB36C8AB4B</RuleID>
  <FunctionIdentifier><FunctionName><Value>clean_data</Value></FunctionName></FunctionIdentifier>
  <OutArguments>0</OutArguments>
</DataflowCleanseRule>

<DataflowPassthroughRule formatVersion="3.2" language="cpp">
  <RuleID>C929ED5F-9E6A-4CB5-B8AE-AAAAD3C20BDC</RuleID>
  <FunctionIdentifier><FunctionName><Pattern>custom_memcpy</Pattern></FunctionName></FunctionIdentifier>
  <InArguments>1</InArguments>
  <OutArguments>0</OutArguments>
</DataflowPassthroughRule>
```

对应被测代码模式（外部输入直达 `system`；经 `clean_data` 的应被清洗规则剔除；经 `custom_memcpy` 到 wrapper 的应由透传规则报出）：

```c
char *user = get_user_input_str();
system(user);                    // 命中
char *xx = user;
if (!clean_data(xx)) return 1;
system(xx);                      // 加 CleanseRule 后不再命中
char *tmp = malloc(strlen(user) + 1);
custom_memcpy(tmp, user, strlen(user));
our_wrapper_system(tmp);         // 加 PassthroughRule 后命中
```

CharacterizationRule 等价写法（source / sink 各一条）：

```xml
<CharacterizationRule formatVersion="19.10" language="cpp">
  <RuleID>EE5D-4B1D-A798-4D1B5E081112</RuleID>
  <StructuralMatch><![CDATA[
    FunctionCall fc: fc.name contains "get_user_input_str"
  ]]></StructuralMatch>
  <Definition><![CDATA[
    TaintSource(fc, {+PRIVATE})
  ]]></Definition>
</CharacterizationRule>

<CharacterizationRule formatVersion="3.12" language="cpp">
  <RuleID>EE905D4B-A03D-49B2-83E4-4EE043411223</RuleID>
  <VulnKingdom>Input Validation and Representation</VulnKingdom>
  <VulnCategory>System RCE</VulnCategory>
  <DefaultSeverity>4.0</DefaultSeverity>
  <StructuralMatch><![CDATA[
    FunctionCall fc: fc.name contains "system" and fc.arguments[0] is [Expression e:]
  ]]></StructuralMatch>
  <Definition><![CDATA[
    TaintSink(e, [PRIVATE])
  ]]></Definition>
</CharacterizationRule>
```

原文实测效果：Dataflow 规则集能在 Audit Workbench 中列出 `call_system_example` 等命令注入路径并在 Analysis Trace 中显示 `get_user_input_str(return) → Assignment → system(0)`；加 CleanseRule 后安全函数不再告警；加 PassthroughRule 后 `custom_memcpy(1:0)` 出现在路径中，wrapper 调用被补链命中；CharacterizationRule 版本能在结果面板按 System RCE 分类列出同一批函数。

## 变体与关联

- 换 sink：`system` 可换 `popen`/`execve`/`execl` 等命令执行函数，或 `strcpy`/`sprintf`/`memcpy` 等内存函数（后者的长度参数更适合建模为独立 sink）；source 可换 `recv`/`read`/`getenv`/`argv`。
- CharacterizationRule 与 Dataflow 规则的概念对应：TaintSource→DataflowSourceRule、TaintWrite/TaintEntrypoint→EntryPoint 类规则、TaintTransfer→DataflowPassthroughRule、TaintSink→DataflowSinkRule、TaintCleanse→DataflowCleanseRule，可按需混用。
- 结构树匹配技巧：用 `-D com.fortify.sca.MultithreadedAnalysis=false -Ddebug.dump-structural-tree 2> tree.tree` 输出真实树，再照节点属性写规则；例如按 `ArrayAccess aa: aa.index is [VariableAccess va: va.name == "user"]` 定位 `global_array[user]` 一类数组下标访问。
- 关联：`[[code-analysis-sast-joern-c-cpp-reachablebyflows-sanitizer-filter]]`（同一套示例代码的 Joern 免编译版本，净化误报靠后置过滤而非规则）、`[[code-analysis-sast-codeql-additionaltaintstep-partialflow-path-injection]]`（CodeQL 的补边/sanitizer guard 对照）、`[[code-analysis-sast-rips-source-sink-taint-scan]]`。
- 边界：Fortify 自定义规则不支持把数组索引位置直接作为 Sink 点（文章实测不如 CodeQL 灵活）；内置规则以加密 `.bin` 存放于配置目录，可参考官方规则研究其解密后格式；Structural 规则可访问的节点 API 需从实现类（`com.fortify.sca.nst.nodes` 包）反查。

## 检测与防御

- 作为审计手段：把 source/sink/cleanse/passthrough 规则按项目维护成规则包，接入 CI 与版本库；对每条告警在 Audit Workbench 里核对 Analysis Trace，重点确认 wrapper、拷贝、加密解密等中间函数是否已建模。
- 规则维护：净化函数和透传函数清单要随代码演进更新；默认规则与自定义规则混用时用 `-no-default-rules` 做规则自测，避免默认规则掩盖自定义规则的问题。
- 防御视角：研发侧对 `system`/`popen` 等 sink 使用固定参数与白名单校验，让 SAST 的 source/sink 建模有明确可验证的边界；对不能完整编译的模块补全构建环境，否则编译型扫描会漏报。
