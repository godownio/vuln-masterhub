---
id: code-analysis-sast-codeql-bcopy-mbuf-data-guarded-size-predicate
title: CodeQL/QL 查 XNU 网络数据 bcopy 溢出：DataFlow source=mbuf_data、sink=__builtin___memmove_chk 源指针且大小未过 checkedSize，用 Guards 控制流 + globalValueNumber + min()/lowerBound 谓词过滤已做边界检查的调用
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: codeql-ql-bcopy-mbuf-data-guarded-size-predicate
tags:
- codeql
- ql
- sast
- dataflow
- cpp
- guards
- bounds-check
- false-positive
- vulnerability-discovery
- xnu
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1402
  verified_at: '2026-12-20T02:39:29+08:00'
  notes: 已对照原文核对：第一版与最终版 QL 查询源码（isSource=mbuf_data、isSink=__builtin___memmove_chk getArgument(1)、guardedSize/minSize/checkedSize 谓词、Guards+globalValueNumber+relOpWithSwapAndNegate）与原文逐字一致；XNU QL 快照构建说明与原文一致。
url: /docs/code-analysis/static/sast/code-analysis-sast-codeql-bcopy-mbuf-data-guarded-size-predicate/
draft: false
kb_aliases:
- QL bcopy 网络数据查询
- CodeQL bcopy of network data
- guardedSize 谓词
- minSize checkedSize 谓词
- Guards 控制流边界检查
- globalValueNumber 对齐 size 表达式
- relOpWithSwapAndNegate
- mbuf_data DataFlow source
- __builtin___memmove_chk sink
- XNU QL 快照
---

## 一句话结论

在 C/C++ 的 QL（Semmle QL，CodeQL 前身）里找「网络回包数据被拷进内核内存且拷贝长度未检查」这类 bug：用 `DataFlow::Configuration` 把 source 定为 `mbuf_data`（返回 mbuf 网络数据指针的调用）、sink 定为 `__builtin___memmove_chk`（bcopy 的实现）的源指针参数 `getArgument(1)`，并附加条件「长度参数 `getArgument(2)` 不是常量 / 未通过 `checkedSize`」；`checkedSize` 由 `lowerBound(size) >= 0` 与 `guardedSize or minSize` 组成——`guardedSize` 用 Guards 库确认 `size < limit`（含 `>= limit` 提前返回的等价写法）守卫了使用点并用 `globalValueNumber` 确认比较的就是同一表达式，`minSize` 识别 `size = min(n, limit)`——以此剔除已做边界检查的误报。原文用它在 XNU 中发现 `nfsm_chain_get_fh` 等一批溢出（CVE-2018-4259 等）。

## 原理

- **要查的漏洞模式**：`bcopy(src, dst, len)` 把网络数据（mbuf）拷入内核内存；若 `len` 没有被边界检查，而 `src` 又来自攻击者可控的网络数据，就可能形成内核内存破坏。原作者思路：先查「mbuf 网络数据流入 bcopy 源指针」的所有调用，再把「size 参数已做边界检查」的调用过滤掉。
- **第一版简单查询**：`class MyCfg extends DataFlow::Configuration`；`isSource` 判断 `source.asExpr().(FunctionCall).getTarget().getName() = "mbuf_data"`；`isSink` 判断 `exists(FunctionCall call | sink.asExpr() = call.getArgument(1) and call.getTarget().getName() = "__builtin___memmove_chk" and not call.getArgument(2).isConstant())`——即 mbuf 网络数据流入 `__builtin___memmove_chk` 的源指针参数（getArgument(1)），且长度参数（getArgument(2)）不是常量。`from DataFlow::PathNode sink, source, MyCfg dataFlow where dataFlow.hasFlowPath(source, sink) select ...` 输出路径。因为宏的大量使用，结果中有很大一部分来自 `nfsm_chain_get_fh` 宏——它不做任何边界检查；这个简单查询据此发现了多个严重漏洞。
- **为何要改进**：正确检查了 size 边界的 bcopy 调用没有问题，而第一版在修复后仍会持续报告同样结果；因此要细化到「size 未被检查」才报。
- **guardedSize 谓词（识别 if 边界检查）**：`GuardCondition guard` 来自 `semmle.code.cpp.controlflow.Guards`，`guard.controls(block, branch)` 找到被该 if 条件控制的代码块；`block.contains(size)` 且 `globalValueNumber(size) = globalValueNumber(sz)`（`semmle.code.cpp.valuenumbering.GlobalValueNumbering`）保证条件里比较的 `sz` 与代码块中使用的 `size` 是同一表达式（可识别 `packet.data.size` 这类非平凡表达式）；`relOpWithSwapAndNegate(guard, sz, limit, Lesser(), strict, branch)` 判断关系运算是否保证 `size < limit`，并处理操作数交换与逻辑取反——因此两种常见写法都能识别：`if (size < limit) { ... size ... }` 与 `if (size >= limit) { return -1; } else { ... size ... }`。
- **minSize 谓词（识别 min 截断）**：`DataFlow::localFlow(source, sink)` 且 `source` 是名为 `min` 的调用、`size = sink.asExpr()`，即 `size = min(n, limit); ... size ...`。
- **checkedSize 组合**：`lowerBound(size) >= 0 and (guardedSize(_, size, _, _) or minSize(size))`（`lowerBound` 来自 `semmle.code.cpp.rangeanalysis.SimpleRangeAnalysis` / `RangeAnalysisUtils`）——额外要求下界非负，排除可能为负的整数溢出情形。最终查询在 `isSink` 中用 `not checkedSize(call.getArgument(2))` 取代 `not call.getArgument(2).isConstant()`，减少误报。
- **适用性与局限**：该查询简单直接——「bcopy 从 mbuf 拷数据」本身不违规，关键是 size 无边界检查；在 XNU 上运行后大量结果指向 `nfsm_chain_get_fh` 宏（漏洞见 [[code-analysis-cve-2018-4259-xnu-nfs-client-nfsm-chain-get-fh-fhlen-heap-overflow]]）。谓词是保守近似：guardedSize 只看「size 出现在 if 条件中且比较方向正确」，不等价于完整语义验证；minSize 仅按函数名识别——仍需人工复核。

## 触发条件

- 目标为 C/C++ 代码，有对应 QL/CodeQL 数据库（或可构建快照）；
- 代码中存在将网络/协议数据拷入内核内存的 memcpy 族调用（原文以 `mbuf_data` 为 source、以 `__builtin___memmove_chk` 为 bcopy 的底层实现、`min` 为截断函数名）；
- 可用 QL for Eclipse（或 CodeQL CLI）运行 path-problem 查询，并导入 `cpp`、`DataFlow`、`TaintTracking`、`Guards`、`GlobalValueNumbering`、`SimpleRangeAnalysis`/`RangeAnalysisUtils` 库；
- 对 XNU：LGTM 用 Linux worker 构建项目而 XNU 只能在 Mac 上构建，需在 Mac 上手动构建 QL 快照（原文用 Jeremy Andrus 的脚本构建了 10.13.4/10.13.5/10.13.6 三个快照，10.14 源码尚未发布）。

## 利用步骤

1. 选定污点模型：`isSource` = 名为 `mbuf_data` 的函数调用；`isSink` = 名为 `__builtin___memmove_chk` 的调用中 `getArgument(1)`（源指针）作为 sink 表达式，并附加 `not checkedSize(call.getArgument(2))`（第一版为 `not call.getArgument(2).isConstant()`）。
2. 写 `DataFlow::Configuration`（`MyCfg`），`from DataFlow::PathNode sink, source, MyCfg dataFlow where dataFlow.hasFlowPath(source, sink) select ...` 输出路径。
3. 写 `guardedSize`：`GuardCondition.controls(block, branch)` + `block.contains(size)` + `globalValueNumber(size) = globalValueNumber(sz)` + `relOpWithSwapAndNegate(guard, sz, limit, Lesser(), strict, branch)`，识别 `if (size < limit)` 与 `if (size >= limit) return; else ...` 两种边界检查。
4. 写 `minSize`：`DataFlow::localFlow` 起点为 `min(...)` 调用、终点为 `size`。
5. 写 `checkedSize(size) = lowerBound(size) >= 0 and (guardedSize(...) or minSize(size))` 作为 sink 过滤条件。
6. 导入 `semmle.code.cpp.valuenumbering.GlobalValueNumbering`、`semmle.code.cpp.controlflow.Guards`、`semmle.code.cpp.dataflow.DataFlow`、`semmle.code.cpp.dataflow.TaintTracking`、`semmle.code.cpp.rangeanalysis.RangeAnalysisUtils`、`semmle.code.cpp.rangeanalysis.SimpleRangeAnalysis`、`DataFlow::PathGraph`，建库/构建快照后运行；原文在 XNU 上即命中 `nfsm_chain_get_fh` 等未检查长度处。
7. 人工复核告警：确认比较方向、同一表达式、size 来源与 limit 是否为目标缓冲区大小（谓词只用于过滤明显已检查的调用）。

## PoC

最终查询（原文，完整）：

```ql
/**
 * @name bcopy of network data
 * @description Copying a variable-sized network buffer into kernel memory
 * @kind path-problem
 * @problem.severity warning
 * @id apple-xnu/cpp/bcopy-negative-size
 */

import cpp
import semmle.code.cpp.valuenumbering.GlobalValueNumbering
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.dataflow.DataFlow
import semmle.code.cpp.dataflow.TaintTracking
import semmle.code.cpp.rangeanalysis.RangeAnalysisUtils
import semmle.code.cpp.rangeanalysis.SimpleRangeAnalysis
import DataFlow::PathGraph

predicate guardedSize(GuardCondition guard, Expr size, Expr limit,
                      RelationStrictness strict) {
  exists (boolean branch, Expr sz, BasicBlock block
  | guard.controls(block, branch) and
    block.contains(size) and
    globalValueNumber(size) = globalValueNumber(sz) and
    relOpWithSwapAndNegate(guard, sz, limit, Lesser(), strict, branch))
}

predicate minSize(Expr size) {
  exists (DataFlow::Node source, DataFlow::Node sink
  | DataFlow::localFlow(source, sink) and
    source.asExpr().(FunctionCall).getTarget().getName() = "min" and
    size = sink.asExpr())
}

predicate checkedSize(Expr size) {
  lowerBound(size) >= 0 and
  (guardedSize(_, size, _, _) or minSize(size))
}

class MyCfg extends DataFlow::Configuration {
  MyCfg() {
    this = "MyCfg"
  }

  override predicate isSink(DataFlow::Node sink) {
    exists (FunctionCall call
    | sink.asExpr() = call.getArgument(1) and
      call.getTarget().getName() = "__builtin___memmove_chk" and
      not checkedSize(call.getArgument(2)))
  }

  override predicate isSource(DataFlow::Node source) {
    source.asExpr().(FunctionCall).getTarget().getName() = "mbuf_data"
  }
}

from DataFlow::PathNode sink, DataFlow::PathNode source, MyCfg dataFlow
where dataFlow.hasFlowPath(source, sink)
select sink, source, sink, "bcopy of network data"
```

（第一版 `isSink` 为 `not call.getArgument(2).isConstant()`，无三类谓词。）

## 变体与关联

- **被它发现的漏洞**：[[code-analysis-cve-2018-4259-xnu-nfs-client-nfsm-chain-get-fh-fhlen-heap-overflow]]（XNU NFS `nfsm_chain_get_fh` 无边界检查，CVE-2018-4259/4286/4287/4288/4291 组）。
- **同库 CodeQL 查询手法**：[[code-analysis-sast-codeql-cpp-array-oob-offset-sink-sanitizer]]（同样用 `globalValueNumber` 对齐边界检查，但走 `isSanitizer` + 数组下标 sink）、[[code-analysis-sast-codeql-cpp-system-command-injection-taint]]（`isSanitizer` + globalValueNumber 对齐校验函数）、[[code-analysis-sast-codeql-c-message-handler-table-request-taint]]（表驱动 handler 建模，用 `ArgumentMustBeCheckedFunctionCall` 处理长度参数）。
- **变体**：把 source 换成其他网络/外设取数函数，或 sink 换成其他 memcpy 族（`bcopy` 映射到 `__builtin___memmove_chk`）；需要跨函数传播时可把 `DataFlow::Configuration` 换成 `TaintTracking::Configuration`（原文 import 了 TaintTracking 但查询用的是 DataFlow）。同团队前作「bcopy 大小参数可为负」的查询在 Apple NFS 无盘启动发现 CVE-2018-4136、CVE-2018-4160，本查询是「bcopy 源缓冲区用户可控」的简单变体。

## 检测与防御

- **防御性用法**：把该查询作为 CI/审计规则跑在内核或网络协议解析代码上，要求所有把网络数据拷入内核内存的 memcpy 族调用点的长度参数通过 `checkedSize`（`guardedSize` 或 `minSize` 且 `lowerBound >= 0`），未通过者人工复核。
- **降低误报**：谓词是保守近似——确认 `limit` 确实是目标缓冲区大小、比较方向正确、`min` 用于截断；对否定/短路逻辑、封装函数、循环内检查等 Guard 库覆盖不到的情况需补 `isSanitizer` 或手工检查。
- **局限**：仅按函数名匹配 `mbuf_data`/`__builtin___memmove_chk`/`min`，换名或封装即漏报；`lowerBound >= 0` 只排除「可能为负」的简单情形，不能证明 size 一定小于缓冲区。
