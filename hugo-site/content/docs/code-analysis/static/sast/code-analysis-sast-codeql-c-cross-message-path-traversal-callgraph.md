---
id: code-analysis-sast-codeql-c-cross-message-path-traversal-callgraph
title: CodeQL 查跨消息两阶段路径遍历：字符串库函数补边 + FileOpenFunction 路径参数 sink，污点断链时改用 mayCallFunction 调用图枚举 handler→fopen/open
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: codeql-c-cross-message-path-traversal-callgraph
tags:
- codeql
- sast
- path-traversal
- taint-tracking
- call-graph
- cpp
- message-protocol
- fopen
- false-negative
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1327
  verified_at: '2026-12-16T17:34:19+08:00'
  notes: 已对照 4601 原文全文与 img/01-05 逐项核对：FileOpenFunction（fopen/open，路径参数 index 0）isSink 与 isTaintedString（memcpy/_fmemcpy/memmove/strcpy/strncpy/strcat/strncat 第1参→第0参；sprintf n>=1、snprintf n>=2 源参数→第0参）与正文代码一致；mayCallFunction 递归调用图查询（fc.getEnclosingFunction()=caller or mayCallFunction(fc.getTarget(),fc)、not fc.getArgument(path).isConstant()）与正文一致；『直接污点跟踪查询无返回（跨两条消息：第一条设文件名、第二条读/写文件）→调用图分诊 5 个结果、人工确认 2 个真实路径遍历（1 写 1 读、攻击者提供路径）』与原文叙述一致；与 4601 img 无冲突。标题/别名/正文无比赛名，无 sources 字段，domain=code-analysis 与 path 首段一致，无受影响版本。未运行 CodeQL。
url: /docs/code-analysis/static/sast/code-analysis-sast-codeql-c-cross-message-path-traversal-callgraph/
draft: false
kb_aliases:
- CodeQL 路径遍历 C
- FileOpenFunction sink
- isTaintedString 补边
- mayCallFunction 调用图
- 跨消息状态路径遍历
- fopen open 路径参数污点
- 两阶段消息攻击污点断链
---

## 一句话结论

C 代码的路径遍历 sink 可建模为 `FileOpenFunction`（`fopen`/`open` 第 0 参路径）并用 `isTaintedString` 给 `memcpy`/`strcpy`/`strcat`/`sprintf`/`snprintf` 等字符串库函数补 `isAdditionalTaintStep`；但当文件名由一条消息写入状态、另一条消息才读取并打开文件（两阶段跨消息攻击）时，单入口污点跟踪会完全断链返回空结果，此时改用递归 `mayCallFunction` 调用图查询列出 `MessageHandlerFunction` 到非常量路径 `fopen`/`open` 的全部调用路径，5 个候选中人工确认出 2 个真实路径遍历（1 个写文件、1 个读文件）。

## 原理

- **路径遍历污点配置**：`import semmle.code.cpp.dataflow.TaintTracking`，`Configuration` 的 `isSink` 定义为 `exists(FunctionCall fc, FileOpenFunction fof | fc.getTarget() = fof and fc.getArgument(fof.getPathParameter()) = sink.asExpr())`，其中 `class FileOpenFunction extends Function { FileOpenFunction() { this.hasName("fopen") or this.hasName("open") } int getPathParameter() { result = 0 } }`。
- **字符串库函数补边**：污点流在字符串拷贝/拼接/格式化调用处断开，需写 `isTaintedString(Expr expSrc, Expr expDest)` 并在 `isAdditionalTaintStep` 调用：
  - 内存/字符串拷贝类：`memcpy`/`_fmemcpy`/`memmove`/`strcpy`/`strncpy`/`strcat`/`strncat`，源为 `getArgument(1)`、目的为 `getArgument(0)`；
  - 格式化类：`sprintf` 源为第 `n >= 1` 个参数、`snprintf` 源为第 `n >= 2` 个参数（跳过格式串/长度参数），目的均为 `getArgument(0)`。
- **为何污点跟踪会漏**：原文对目标设备运行上述查询“根本没有返回任何内容”。实际漏洞利用需要发送两种不同消息：第一条消息设置文件名，第二条消息用该名称读/写文件。文件名来自跨消息持久化的状态，而非同一 handler 调用内从请求指针直达文件打开点，故从 `pRequest` 出发的进程内污点分析找不到路径。
- **调用图兜底**：用递归谓词定义调用图 `mayCallFunction(Function caller, FunctionCall fc) { fc.getEnclosingFunction() = caller or mayCallFunction(fc.getTarget(), fc) }`（`fc` 在 `caller` 内直接调用，或经 `fc.getTarget()` 递归可达）。查询 `from MessageHandlerFunction mhf, FunctionCall fc, FileOpenFunction fof where mayCallFunction(mhf, fc) and fc.getTarget() = fof and not fc.getArgument(fof.getPathParameter()).isConstant()`，输出 handler 与文件打开调用点。`not …isConstant()` 排除硬编码路径的调用，只留可疑的非常量路径。
- **效果与局限**：查询给出 5 个结果，人工复核确认其中 2 个为真实路径遍历漏洞（一个写文件、一个读文件，路径都由攻击者提供）。调用图查询只是启发式分诊，不证明数据流；但能覆盖污点跟踪因跨消息状态而丢失入口的情形。

## 触发条件

- 已有表驱动消息 handler 的 QL 建模 `MessageHandlerFunction`（见关联卡）与可用 CodeQL C/C++ 数据库。
- 目标代码用 `fopen`/`open` 打开由消息数据或消息间共享状态决定的路径，且路径可能经过字符串库函数处理。
- 单纯 taint tracking 查询无结果或漏报，怀疑路径来自跨消息存储状态。

## 利用步骤

1. 定义 `FileOpenFunction` 与基于 `TaintTracking::Configuration` 的配置，`isSink` 匹配其第 0 参。
2. 实现 `isTaintedString` 覆盖 `memcpy`/`_fmemcpy`/`memmove`/`strcpy`/`strncpy`/`strcat`/`strncat`/`sprintf`/`snprintf`，挂到 `isAdditionalTaintStep`。
3. 运行；若返回空但代码确有文件读写路径，说明源不在单次 handler 入参数据流里，转步骤 4。
4. 跑 `mayCallFunction` 调用图查询，加 `not fc.getArgument(fof.getPathParameter()).isConstant()` 过滤常量路径。
5. 人工审查每个候选：追踪文件名来源（是否由另一条消息写入结构体/全局状态）、检查是否有 `..`/绝对路径校验，确认读写方向。

## PoC

```ql
class FileOpenFunction extends Function {
  FileOpenFunction() { this.hasName("fopen") or this.hasName("open") }
  int getPathParameter() { result = 0 } // filename parameter index
}

predicate isTaintedString(Expr expSrc, Expr expDest) {
  exists(FunctionCall fc, Function f |
    expSrc = fc.getArgument(1) and expDest = fc.getArgument(0) and f = fc.getTarget() and (
      f.hasName("memcpy") or f.hasName("_fmemcpy") or f.hasName("memmove") or
      f.hasName("strcpy") or f.hasName("strncpy") or f.hasName("strcat") or f.hasName("strncat"))
  )
  or exists(FunctionCall fc, Function f, int n |
    expSrc = fc.getArgument(n) and expDest = fc.getArgument(0) and f = fc.getTarget() and (
      (f.hasName("sprintf") and n >= 1) or (f.hasName("snprintf") and n >= 2))
  )
}

// 在 TaintTracking::Configuration 中：
override predicate isSink(DataFlow::Node sink) {
  exists(FunctionCall fc, FileOpenFunction fof |
    fc.getTarget() = fof and fc.getArgument(fof.getPathParameter()) = sink.asExpr())
}
override predicate isAdditionalTaintStep(DataFlow::Node node1, DataFlow::Node node2) {
  isTaintedString(node1.asExpr(), node2.asExpr())
}
```

```ql
predicate mayCallFunction(Function caller, FunctionCall fc) {
  fc.getEnclosingFunction() = caller or mayCallFunction(fc.getTarget(), fc)
}

from MessageHandlerFunction mhf, FunctionCall fc, FileOpenFunction fof
where mayCallFunction(mhf, fc)
  and fc.getTarget() = fof
  and not fc.getArgument(fof.getPathParameter()).isConstant()
select mhf, "$@ may have a path to $@", mhf, mhf.toString(), fc, fc.toString()
```

## 变体与关联

- handler 表建模、请求指针 source 与 `ArrayExpr`/长度参数 sink 见 [[code-analysis-sast-codeql-c-message-handler-table-request-taint]]。
- 其他污点断点与补边：[[code-analysis-sast-codeql-custom-taint-steps]]（Java 默认传播缺失）、[[code-analysis-sast-codeql-cpp-external-function-taint-model]]（C/C++ 外部函数建模）、[[code-analysis-sast-codeql-additionaltaintstep-partialflow-path-injection]]（Java path-injection 官方规则与 Partial flow）。
- 路径遍历的另一类方案：[[code-analysis-sast-codeql-additionaltaintstep-partialflow-path-injection]] 中 `ContainsDotDotSanitizer`/`guarded` 处理的是同进程数据流，不能覆盖跨消息状态，需调用图分诊兜底。
- 边界：`mayCallFunction` 递归不区分调用上下文，结果可能含误报；`isTaintedString` 只覆盖列出的 C 库函数，自定义拷贝函数需补充。

## 检测与防御

- 代码侧：文件路径来自消息或跨消息状态时，拒绝 `..`、绝对路径与空字节，做规范化后限定在白名单目录内；跨消息共享的路径字段应存句柄或受限枚举而非原始字符串。
- 规则侧：字符串函数补边纳入 CodeQL C/C++ 规则套件；对 `fopen`/`open` 非常量路径建立调用图候选清单定期人工复核，避免仅依赖污点结果造成漏报。
