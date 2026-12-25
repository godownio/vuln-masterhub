---
id: code-analysis-sast-ql-mcopydata-tainted-size-m-mtod-xnu
title: QL 污点跟踪挖 XNU m_copydata 越界：TaintTracking source=m_mtod（mtod 宏数据指针），sink=名称匹配 %copydata 的调用 getArgument(2)（第 3 个实参，size 参数），手工构建 XNU QL 快照后用 QL for Eclipse 运行，9 条结果中命中 icmp_error 溢出
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: ql-mcopydata-tainted-size-m-mtod-xnu
tags:
- codeql
- ql
- sast
- taint-tracking
- cpp
- xnu
- mbuf
- m_copydata
- vulnerability-discovery
- false-positive
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1407
  verified_at: '2026-12-20T05:22:47+08:00'
  notes: 已对照原文核对：QL 查询全文（TaintTracking::Configuration、isSource m_mtod、isSink %copydata 的 getArgument(2)、select 语句、@kind path-problem、@id apple-xnu/cpp/mbuf-copydata-with-tainted-size）逐字一致；9 条结果中 icmp_error 为真、其余 8 条误报；LGTM 用 Linux worker 无法构建只能在 Mac 编译的 XNU；手工构建 10.13.4/10.13.5/10.13.6 快照；10.14 源码未发布；QL for Eclipse 运行，均与原文一致；未实测。
url: /docs/code-analysis/static/sast/code-analysis-sast-ql-mcopydata-tainted-size-m-mtod-xnu/
draft: false
kb_aliases:
- mbuf copydata with tainted size
- QL m_copydata 查询
- m_mtod source
- '%copydata sink'
- XNU QL 快照
- LGTM 不能构建 XNU
- QL for Eclipse 运行 XNU
- icmp_error 变体分析
---

## 一句话结论

用 Semmle QL（CodeQL 前身）在 XNU 内核里做变体分析，找「m_copydata 的拷贝长度来自不可信网络数据」的调用：写 `TaintTracking::Configuration`，source 定为 `getName() = "m_mtod"` 的函数调用（`mtod` 宏展开，返回 mbuf 数据指针），sink 定为名称 `matches("%copydata")` 的调用 `getArgument(2)`（第 3 个实参，即 size/len 参数）；XNU 不能在 LGTM 上查询，需在 macOS 上手工为 10.13.4/10.13.5/10.13.6 构建 QL 快照并用 QL for Eclipse 运行——查询返回 9 条结果，第一条即 `icmp_error` 的 icmplen 溢出（CVE-2018-4407），其余 8 条被作者判为误报。

## 原理

- **变体分析出发点**：从「`mbuf_copydata` 被传入用户可控 size 参数」的已知 bug 出发，找同类「copy 长度参数来自不可信数据」的调用点。
- **source = `m_mtod`**：原文选择名为 `m_mtod` 的函数调用作为 taint source——`mtod` 宏展开到它，返回 mbuf 的数据指针，\"很可能会返回不受信任的数据\"。原文也说明 `m_mtod` 只是 XNU 内核中不受信任数据的众多来源之一，为了让查询尽可能简单没有包含其它来源。
- **sink = `%copydata` 第 2 参**：`exists (FunctionCall call | call.getArgument(2) = sink.asExpr() and call.getTarget().getName().matches("%copydata"))`——即按名称匹配 copydata 族函数（`m_copydata`）的 size 参数（QL 的 getArgument(2) 是调用参数列表里的第 3 个实参：mbuf、offset、len、dst 中的 len）。
- **查询结构**：`class Config extends TaintTracking::Configuration`（`Config() { this = "tcphdr_flow" }`），`from Config cfg, DataFlow::PathNode source, DataFlow::PathNode sink where cfg.hasFlowPath(source, sink) select sink, source, sink, "m_copydata with tainted size."`，`@kind path-problem`、`@id apple-xnu/cpp/mbuf-copydata-with-tainted-size`，import `cpp`、`semmle.code.cpp.dataflow.TaintTracking`、`DataFlow::PathGraph`。
- **结果**：查询返回 9 个结果，第一个是漏洞 `icmp_error`（`m_copydata(n, 0, icmplen, &icp->icmp_ip)` 中 icmplen 来自不可信包）；其余 8 个都是误报——作者认为代码足够复杂所以它们是错误的查询结果，简单查询的代价就是误报与单一 source 的漏报。
- **XNU 快照与运行环境**：LGTM 使用 Linux worker 构建项目，而 XNU 只能在 Mac 上构建，因此无法在 LGTM 查询；作者参照 Jeremy Andrus 的博客说明/脚本在 Mac 上为三个最新发布的 XNU 版本（10.13.4、10.13.5、10.13.6）手动构建了快照；Apple 尚未发布 10.14（Mojave/iOS 12）源码，故没有该版本快照；查询用 QL for Eclipse 运行。

## 触发条件

- 目标为 C/C++ 代码且有 QL/CodeQL 数据库或可构建快照；对 XNU 需在 macOS 上手工构建（10.14 源码未发布前无法建对应快照）。
- 能运行 QL for Eclipse（或等价 CodeQL CLI），可导入 `cpp`、`TaintTracking`、`DataFlow::PathGraph` 库，运行 path-problem 查询。
- 代码中存在 copy 家族的 mbuf 拷贝函数（`m_copydata`）且其长度参数可能来自不可信网络数据（`mtod`/`m_mtod` 取得的指针所指数据）。

## 利用步骤

1. 选定污点模型：source = `m_mtod` 函数调用；sink = 名称 `%copydata` 调用的 `getArgument(2)`（size 参数）。
2. 写 `TaintTracking::Configuration`（isSource / isSink）与 `@kind path-problem` 元数据。
3. 在 macOS 上为要查的 XNU 版本手工构建 QL 快照（原文构建 10.13.4/10.13.5/10.13.6；参考 XNU for macOS 构建脚本）。
4. 用 QL for Eclipse 运行查询，输出污点路径（`select sink, source, sink, "m_copydata with tainted size."`）。
5. 人工复核结果：9 条里确认 `icmp_error` 那条为真（icmplen 溢出，见关联卡），其余 8 条判为误报。

## PoC

原文查询（完整）：

```ql
/**
 * @name mbuf copydata with tainted size
 * @description Calling m_copydata with an untrusted size argument
 *              could cause a buffer overflow.
 * @kind path-problem
 * @problem.severity warning
 * @id apple-xnu/cpp/mbuf-copydata-with-tainted-size
 */

import cpp
import semmle.code.cpp.dataflow.TaintTracking
import DataFlow::PathGraph

class Config extends TaintTracking::Configuration {
  Config() { this = "tcphdr_flow" }

  override predicate isSource(DataFlow::Node source) {
    source.asExpr().(FunctionCall).getTarget().getName() = "m_mtod"
  }

  override predicate isSink(DataFlow::Node sink) {
    exists (FunctionCall call
    | call.getArgument(2) = sink.asExpr() and
      call.getTarget().getName().matches("%copydata"))
  }
}

from Config cfg, DataFlow::PathNode source, DataFlow::PathNode sink
where cfg.hasFlowPath(source, sink)
select sink, source, sink, "m_copydata with tainted size."
```

## 变体与关联

- 本查询命中并用来佐证的漏洞：[[code-analysis-cve-2018-4407-xnu-icmp-error-mbuf-copydata-icmplen-heap-overflow]]（`icmp_error` 的 `m_copydata(n, 0, icmplen, &icp->icmp_ip)`）。
- 同一作者/同系列 XNU 的 QL 查询：bcopy of network data 查询 [[code-analysis-sast-codeql-bcopy-mbuf-data-guarded-size-predicate]]（DataFlow + Guards/globalValueNumber/min 谓词过滤已检查长度，发现 CVE-2018-4259 等 [[code-analysis-cve-2018-4259-xnu-nfs-client-nfsm-chain-get-fh-fhlen-heap-overflow]]）。
- 变体：把 source 从 `m_mtod` 扩为全部不可信网络数据来源可减少漏报（原文为简洁只取其一）；把 `%copydata` 收窄/扩展可迁移到其它 mbuf 拷贝族；加入 bcopy 卡那类「长度已检查」谓词可压掉误报；换 target 库（如 Android 内核）时需重建快照。

## 检测与防御

- 对防御/研发方：把同样的污点查询纳入 XNU 类内核代码的发布前 SAST 门禁，重点审计 mbuf copy 族函数的长度参数来源；对已发现点（如 `icmp_error`）核对补丁后复查。
- 对 QL 使用者：简单的单 source 查询能用但结果需人工复核（9 条仅 1 条真）；快照版本要与目标源码版本一致（源码未发布就无法取证）；LGTM 式 Linux 构建流水线不能覆盖只能在 macOS 构建的内核项目，需自建构建环境。
- 边界：该查询只管 `%copydata` 名称的调用，长度参数未经 `getArgument(2)` 传入或经由包装函数的上下游数据流可能漏报/误报。
