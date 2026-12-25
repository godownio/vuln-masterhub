---
id: code-analysis-sast-joern-c-cpp-reachablebyflows-sanitizer-filter
title: Joern C/C++ 源码扫描：免编译建 CPG，reachableByFlows 查命令注入数据流并过滤 sanitizer 误报
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: joern-c-cpp-reachablebyflows-sanitizer-filter
tags:
- sast
- joern
- cpp
- taint
- dataflow
- false-positive
- cpg
cve: []
severity: info
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V934
  verified_at: '2026-11-17T23:10:29+08:00'
  notes: 已对照原文全文与 7/7 图核对：importCode/joern-parse/importCpg、cpg.method/cpg.call/Traversal/.l、<operator>.assignment、dotAst、reachableByFlows source/sink 与 clean_data_filter+filterNot 过滤规则、whenTrue 引用计数规则均与原文一致；图 07 输出 ref_leak/ref_bug_else ref_count=1、ref_no_leak=0 与卡片描述一致。dedup 全为 new（最相近 CodeQL additionalTaintStep 仅 0.117，不同工具/机制），知识库内无其他 Joern 专卡；dup-scan 无相关 pair。原文发布日期 2021-03，卡片「2021 年版本」表述成立；非组件类，未设 versions。
url: /docs/code-analysis/static/sast/code-analysis-sast-joern-c-cpp-reachablebyflows-sanitizer-filter/
draft: false
kb_aliases:
- Joern 教程
- Joern 数据流
- reachableByFlows
- clean_data 误报过滤
- CPG 源码扫描
- Joern 引用计数检测
---

## 一句话结论

Joern 不需要编译源码即可把 C/C++ 解析成代码属性图（CPG），用 `cpg.call.name` 把 `get_user_input_str` 这类外部输入函数当 source、把 `system` 的第一个参数当 sink，`sink.reachableByFlows(src).p` 就能列出完整的数据流路径并定位命令注入；Joern 没有 Fortify 那种 DataflowCleanseRule，对净化函数（如 `clean_data`）造成的误报需要遍历 `Path.elements`、把节点转成 `AstNode` 查看其 `astParent` 是否为净化函数调用，再用 `filterNot` 剔除；同一套 AST 遍历也能写引用计数泄漏等结构性规则。

## 原理

- **免编译静态分析**：CodeQL/Fortify 通常需要构建或编译产物，Joern 直接解析源码生成 CPG（抽象语法树、控制流图、数据流图等），适合拿不到完整构建环境的 C/C++ 源码审计与环境搭建。
- **CPG 统一建模**：`cpg.method`、`cpg.call` 等全局对象遍历所有函数/调用；`=`、`+`、`&&` 等运算也被建模为 `<operator>.xxx` 函数调用，因此数据流分析面对的是统一的 Call 节点。
- **source/sink 即两个 Call 集合**：`cpg.call.name("get_user_input_str")` 是外部输入源，`cpg.call.name("system").argument.order(1)` 是 sink（参数序号从 1 开始）；`sink.reachableByFlows(src)` 在整个 CPG 上做可达性/数据流追踪，`.p` 把每条路径以表格形式打印（函数名、行号、文件）。
- **误报来自净化函数**：若数据在到达 sink 前经过 `clean_data(xx)` 校验，路径本身仍然连通，Joern 会报出；工具本身不提供净化规则配置，只能对结果集做后置过滤。`Path.elements` 是路径经过的代码节点，净化调用在路径中表现为 `clean_data(xx)` 下的 `Identifier(xx)`，需要强转 `AstNode` 后看 `astParent` 是否为名为 `clean_data` 的 Call。
- **结构性规则（扩展）**：引用计数泄漏不体现为 source→sink 数据流，而是“某些带 `return` 的分支里没有配对的 `ref_put`”。Joern 可用 `func.controlStructure.whenTrue/whenFalse` 取分支代码块，遍历 `astChildren`，遇到 `ref_get` 计数 +1、`ref_put` -1，遇到 `Return` 时若计数不为 0 即判定泄漏——本质是在 AST/CFG 上做状态跟踪。

## 触发条件

- 已安装 JDK；下载 joern-cli 解压即可运行（无需编译目标源码）。
- 目标为 C/C++ 源码目录（或 Java 类/JAR），且能被 Joern 正确解析。
- 审计者知道 source/sink 的函数名（如自定义输入函数、`system`/`popen` 等）与净化函数名。
- 需要一定的 Scala/编译原理基础来编写与调试图规则（AST/CPG/DDG 图可辅助调试）。

## 利用步骤

1. 启动 Joern，用 `importCode(inputPath="./", projectName="example")` 解析源码；或用 `joern-parse ./` 生成 `cpg.bin` 后 `importCpg("cpg.bin")` 复用。
2. 熟悉 CPG 查询：`cpg.method.name(".*get.*").toList` 看函数，`cpg.call.name("system").l` 看调用；`Traversal` 用 `.l`/`.toList` 转列表，也可直接 `filter`。
3. 写命令注入数据流规则（source/sink + reachableByFlows）。
4. 检查误报路径：查看 `Path.elements` 中是否有净化函数调用，必要时用 `dotAst` 画出子图确认节点父子关系。
5. 用 `filterNot` 剔除经过 `clean_data` 的路径，得到有效告警。
6. 扩展：按控制结构 + 调用计数写引用计数泄漏等结构性规则，打印可疑函数与当前计数。

## PoC

命令注入数据流规则：

```scala
def getFlow() = {
    val src = cpg.call.name("get_user_input_str")
    val sink = cpg.call.name("system").argument.order(1)
    sink.reachableByFlows(src).p
}
```

过滤净化函数误报：

```scala
def clean_data_filter(a: Any): Boolean = {
    if (a.asInstanceOf[AstNode].astParent.isCall) {
        if (a.asInstanceOf[AstNode].astParent.asInstanceOf[Call].name == "clean_data")
            return true
    }
    false
}

def filter_path_for_clean_data(a: Any) = a match {
    case a: Path => a.elements.l.filter(clean_data_filter).size > 0
    case _ => false
}

def getFlow() = {
    val src = cpg.call.name("get_user_input_str")
    val sink = cpg.call.name("system").argument.order(1)
    sink.reachableByFlows(src).filterNot(filter_path_for_clean_data)
}
```

引用计数泄漏的结构性规则（遍历 whenTrue 分支，遇 return 检查 ref_count 是否为 0）：

```scala
var true_block = func.controlStructure.whenTrue.l
var ref_count = 1
if (true_block.size != 0) {
    var block = true_block(0)
    for (elem <- block.astChildren.l) {
        if (elem.isCall && elem.asInstanceOf[Call].name == "ref_put") ref_count -= 1
        if (elem.isCall && elem.asInstanceOf[Call].name == "ref_get") ref_count += 1
        if (elem.isReturn) {
            println("func_name: " + func.name + ", current ref_count: " + ref_count)
            if (ref_count != 0) { /* 标记泄漏 */ }
        }
    }
}
```

原文实测：`call_system_example` 中 `get_user_input_str → system(xx)` 路径被命中，`call_system_safe_example` 的路径因包含 `clean_data` 被过滤；`ref_leak`/`ref_bug_else` 在 return 处 ref_count=1，`ref_no_leak` 为 0。

## 变体与关联

- 变体：C/C++ 的其他 sink 可换成 `popen`/`execve`（命令执行）、`strcpy`/`sprintf`（缓冲区溢出，需结合长度参数）、`memcpy` 等；source 可换成 `recv`、`read`、`getenv`、`argv` 等外部输入。
- 变体：用 `dotAst`/`dotCfg`/`dotDdg` 把图导出到 Graphviz 查看，辅助确认复杂路径与净化节点结构。
- 关联：`[[code-analysis-sast-codeql-additionaltaintstep-partialflow-path-injection]]`（CodeQL 的污点补边与 sanitizer guard，机制与 Joern 后置过滤不同）、`[[code-analysis-sast-tabby-neo4j-controller-sink-callchain]]`、`[[code-analysis-sast-rips-source-sink-taint-scan]]`（其他 source/sink 扫描器）。
- 边界：Joern 对宏、复杂构建配置与跨文件语义的解析能力有限（2021 年版本）；净化函数规则需手工维护，路径过滤基于 AST 父节点，函数被包裹/内联时可能漏判；本卡规则未在现代版本复跑。

## 检测与防御

- 使用建议：把 Joern 作为“无构建环境源码”的快速审计工具，先用宽规则拿到候选路径，再按业务净化函数写过滤；对每条告警人工核对 Path 表格与源码行号。
- 局限对策：净化规则（如 `clean_data`）要按项目维护并版本化；对复杂宏/模板代码结合编译型工具或人工审计；用 CI 定期跑规则并对历史告警去重。
- 防御视角：企业可将 system/popen/strcpy 等高风险 sink 的 Joern 查询接入代码评审/CI 门禁；对引用计数类规则，结合静态规则与运行时检测（泄漏监控）降低漏报。
