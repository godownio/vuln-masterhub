---
id: code-analysis-sast-fortify-controlflow-refcount-rule
title: Fortify ControlflowRule 状态机检测 C/C++ 引用计数泄漏与重复释放
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: fortify-controlflow-refcount-rule
tags:
- sast
- fortify
- cpp
- control-flow
- refcount
- double-free
- resource-leak
cve: []
severity: info
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V937
  verified_at: '2026-11-17T23:52:47+08:00'
  notes: 已对照原文全文及13张图核对：ref_leak/ref_dec_error示例代码与ControlflowRule状态机XML、状态/迁移/error标签均与原文一致；原文该节无扫描结果截图，未复跑Fortify，confidence medium成立
url: /docs/code-analysis/static/sast/code-analysis-sast-fortify-controlflow-refcount-rule/
draft: false
kb_aliases:
- Fortify ControlflowRule
- 引用计数泄漏规则
- 重复释放检测
- ref_get ref_put 状态机
- Fortify 控制流规则
---

## 一句话结论

Fortify 的 ControlflowRule 提供一套状态机 DSL：用 `FunctionIdentifier` 绑定 `ref_get`/`ref_put`，在 `Definition` 中定义 `start → ref_add → ref_dec` 等状态迁移，把"加引用后未经 release 就 return"和"同一对象 release 两次"分别建模为进入 `(error)` 状态，扫描时沿控制流匹配即可同时查出引用计数泄漏与重复减计数两类缺陷。

## 原理

- **为什么普通 source/sink 规则不适用**：引用计数缺陷不是"污点数据从 A 流到 B"，而是"控制流路径上 API 调用配对错误"——某条 `return` 分支缺 `ref_put`，或同一路径 `ref_put` 多次。这属于控制流序列属性，需要状态迁移建模。
- **规则结构**：`FunctionIdentifier id="ref_put"`/`id="ref_get"` 先用 `FunctionName/Pattern` 绑定被跟踪的函数，之后在 `Definition` 里用 `$ref_put`/`$ref_get` 引用；`var p` 声明一个临时变量代表被操作的同一对象（调用参数绑定）。
- **状态定义**：`state start (start)` 声明初始状态；`state leak (error) : "ref.leak"` 声明错误状态及标签——代码路径只要进入 `(error)` 状态即产出告警；其余 `state ref_add;` 等是中间状态。
- **迁移语义**：`start -> ref_add { $ref_get(p) }` 表示当前路径调用 `ref_get`（入参绑定到 p）后从 start 进入 ref_add；`ref_add -> ref_dec { $ref_put(p) }` 表示再调用 `ref_put(p)` 进入 ref_dec；`ref_add -> leak { #return() }` 表示处于 ref_add（已加引用、尚未 release）时遇到函数 `return`，迁入错误状态 leak；`ref_dec -> double_dec { $ref_put(p) }` 表示 release 后再次 `ref_put(p)`，迁入 double_dec；`ref_dec -> checked { #return() }` 表示正常 release 后返回。
- **为什么能同时抓两类**：`ref_leak` 在 `a==2` 分支 `puts` 后直接 `return -1`，此时只执行过 `ref_get`，路径停在 ref_add，命中 `ref_add -> leak`；`ref_dec_error` 在条件分支里已经 `ref_put`，落到公共 `ref_put` 时发生第二次 release，命中 `ref_dec -> double_dec`。状态机对每一条控制流路径独立推进，天然覆盖 if/else 分支与提前返回。

## 触发条件

- 目标 C/C++ 源码已用 `sourceanalyzer -b <id> <构建命令>` 完成编译分析，能拿到控制流模型。
- 目标代码使用成对的引用计数 API（`ref_get`/`ref_put`，或可映射的 `addref`/`release`、`g_object_ref`/`g_object_unref` 等），且名称可被 `Pattern` 匹配。
- 审计者清楚该 API 的配对语义（哪些函数加计数、哪些减计数、是否有隐式释放路径）。

## 利用步骤

1. 确认引用计数 API 的具体函数名与配对方向（加引用 vs 减引用）。
2. 编写 ControlflowRule：`FunctionIdentifier` 绑定 ref_get/ref_put，`Definition` 里定义 start/中间态/error 态及迁移条件，写出"加引用后 return = 泄漏""release 后再 release = 重复释放"两条错误路径。
3. 扫描：`sourceanalyzer -rules ref_rules.xml -b <id> -scan -f out.fpr`（自测时可加 `-no-default-rules` 排除干扰），在结果中按 `VulnCategory`（如 Ref Leak）与错误状态标签（如 `ref.leak`、`ref dec 2`）查看告警。
4. 人工核对每条告警的控制流路径：确认提前 return 的分支是否真的没有其他释放路径，确认重复 release 是否被分支互斥条件排除。
5. 按项目 API 家族扩写规则（多组 get/put、带引用转移语义的容器操作），纳入版本管理复用。

## PoC

被检测的两种缺陷模式：

```c
int ref_leak(int *ref, int a, int b) {
    ref_get(ref);
    if (a == 2) {
        puts("error 2");
        return -1;          /* 未 ref_put 直接返回 → 泄漏 */
    }
    ref_put(ref);
    return 0;
}

int ref_dec_error(int *ref, int a, int b) {
    ref_get(ref);
    if (a == 2) {
        puts("ref_dec_error 2");
        ref_put(ref);       /* 分支里先减一次 */
    }
    ref_put(ref);           /* 公共路径再减一次 → 重复释放 */
    return 0;
}
```

```xml
<ControlflowRule formatVersion="3.4" language="cpp">
  <RuleID>1650899A-908F-4301-B67A-D08E8E331122</RuleID>
  <VulnKingdom>API Abuse</VulnKingdom>
  <VulnCategory>Ref Leak</VulnCategory>
  <DefaultSeverity>3.0</DefaultSeverity>
  <FunctionIdentifier id="ref_put"><FunctionName><Pattern>ref_put</Pattern></FunctionName></FunctionIdentifier>
  <FunctionIdentifier id="ref_get"><FunctionName><Pattern>ref_get</Pattern></FunctionName></FunctionIdentifier>
  <PrimaryState>ref_add</PrimaryState>
  <Definition><![CDATA[
    state start (start);
    state ref_add;
    state ref_dec;
    state checked;
    state leak (error) : "ref.leak";
    state double_dec (error): "ref dec 2";

    var p;
    start -> ref_add { $ref_get(p) }
    ref_add -> ref_dec { $ref_put(p) }
    ref_dec -> double_dec { $ref_put(p) }
    ref_dec -> checked { #return() }
    ref_add -> leak { #return() }
  ]]></Definition>
</ControlflowRule>
```

原文对规则逐条解释如上（`ref_leak` 命中 `ref_add -> leak`，`ref_dec_error` 命中 `ref_dec -> double_dec`），但未给出该 ControlflowRule 的扫描结果截图，实测效果未在原文展示。

## 变体与关联

- 换 API 家族：`addref`/`release`、`g_object_ref`/`g_object_unref`、`kref_get`/`kref_put` 等成对函数可平移同一状态机；把 `ref_put` 换成 `free` 可扩展为"提前 return 泄漏堆内存"的 double-free/UAF 前兆检测。
- 状态机扩展：增加"引用计数迁移/借用"状态、结合 `#return()` 之外的异常/长跳转结束方式；`PrimaryState` 用于指定报告主状态。
- 关联：`[[code-analysis-sast-fortify-custom-taint-rules]]`（同一工具的污点规则家族）、`[[code-analysis-sast-joern-c-cpp-reachablebyflows-sanitizer-filter]]`（Joern 用 AST 计数近似同一引用计数协议检查）、`[[binary-pwn-awdp-uaf-patch-clear-pointer-slot]]`（引用计数错误的二进制侧危害形态）。
- 边界：规则里 `p` 是局部变量绑定，跨函数/容器持有的引用计数转移难以建模；循环、goto、异常路径的状态推进能力有限；本卡未在 Fortify 环境实际复跑，confidence 定为 medium。

## 检测与防御

- 作为审计手段：为项目常用的引用计数 API 维护一组 ControlflowRule，CI 定期扫描新增代码；告警按 `ref.leak`/重复释放标签分流，人工确认分支互斥与后续释放路径。
- 规则工程：把自定义规则与默认规则集分离（`-no-default-rules` 自测），随 API 变更更新 `FunctionIdentifier`；对容器/智能指针封装补充建模，减少漏报。
- 防御视角：研发侧用 RAII/智能指针封装引用计数，避免手工 `return` 路径漏 release；对导出给外部插件的 ref API 做统一封装并配套静态规则与运行时泄漏检测。
