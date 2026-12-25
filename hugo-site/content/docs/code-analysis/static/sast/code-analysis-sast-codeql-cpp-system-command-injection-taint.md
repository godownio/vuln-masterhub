---
id: code-analysis-sast-codeql-cpp-system-command-injection-taint
title: CodeQL C/C++ 命令注入污点查询：TaintTracking::Configuration 配置 source/sink、包装函数并入 sink、globalValueNumber 对齐校验函数做 isSanitizer
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: codeql-cpp-system-command-injection-taint
tags:
- codeql
- sast
- taint-tracking
- cpp
- command-injection
- sanitizer
- dataflow
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V935
  verified_at: '2026-11-17T23:56:44+08:00'
  notes: 已对照原文与截图06/08核对：system 粗筛（3结果含常量与safe）、localTaint 查询、global taint SystemCfg（isSource=get_user_input_str/isSink=system参数0/hasFlowPath）、isSanitizer+globalValueNumber(clean_data) 配置与原文一致；setup（database create/bundle）描述一致。与 array-oob 卡为 related 非同链（sink/模型不同）。
url: /docs/code-analysis/static/sast/code-analysis-sast-codeql-cpp-system-command-injection-taint/
draft: false
kb_aliases:
- CodeQL C++ 命令注入规则
- TaintTracking::Configuration C++
- CodeQL 查 system 调用
- localTaint globalTaint
- isSource isSink 编写
- globalValueNumber 净化
- 包装函数 sink
---

## 一句话结论

在 C/C++ CodeQL 数据库上查 `system` 命令注入：先用 `FunctionCall`+`where` 快速列出所有 `system` 调用并过滤常量参数，再升级为污点查询——`TaintTracking::Configuration` 中 `isSource` 定为取外部输入的函数调用、`isSink` 定为 `system` 第一参数（自定义包装函数如 `our_wrapper_system` 也要一并加入 sink），最后用 `isSanitizer` 配合 `globalValueNumber` 把流入 `clean_data` 校验函数的等值节点判为净化，才能剔除"校验后才执行"的误报；仅用 `TaintTracking::localTaint` 会漏掉跨函数（包装函数）的链。

## 原理

- **QL 是声明式逻辑语言**：`from` 声明变量（如 `FunctionCall fc`，代表所有函数调用这一取值空间），`where` 用逻辑表达式逐步缩小取值空间，`select` 输出结果表；`import cpp` 引入 C/C++ 标准库。理解这个"取值集合 + 约束"模型后，规则调试就是看漏报/误报在哪一步约束错了。
- **第一层筛查**：`fc.getTarget().getName().matches("system")` 找 sink 调用；`not fc.getArgument(0).isConstant()` 过滤 `system("cat /etc/xxx")` 这类常量参数调用，减少噪声。
- **TaintTracking 两种作用域**：`TaintTracking::localTaint(source, sink)` 只在单个函数体内追数据流，跨函数调用即断；`global taint` 通过继承 `TaintTracking::Configuration`、重写 `isSource(DataFlow::Node source)` 与 `isSink(DataFlow::Node sink)`，再用 `cfg.hasFlowPath(source, sink)`（`DataFlow::PathNode`）在整个工程范围追。
- **包装函数漏报的处理**：若 sink 实际是 `our_wrapper_system(xx)`（内部再调 `system`），要么把它也加入 sink（用 `predicate` 封装两种 sink 判断并用 `or` 连接），要么依赖 global taint 穿透函数；前者只适合已知的固定包装层。
- **Sanitizer 的对齐问题**：`isSanitizer` 判定"净化"时，必须确认被净化节点与当前污点节点是同一数据。文中 `clean_data` 校验后返回值/分支与后续 `system` 参数可能不是同一表达式节点，因此用 `semmle.code.cpp.valuenumbering.GlobalValueNumbering` 的 `globalValueNumber(...)` 比较两者的值编号（GVN 等价类），而不是直接比较表达式对象；否则 `clean_data(data_1)` 与 `system(data_2)` 这类"校验的和实际用的不是同一变量"会误判。
- **误报来源**：`isSanitizer` 写得越宽（如只按函数名判断），漏报越多；按值编号对齐可缓解同名不同值问题。

## 触发条件

- 已用 `codeql database create --language=cpp -c "<编译命令>" <db>` 生成 C/C++ 数据库（`make`/`gcc`/`cmake` 均可作为 `-c`）。
- 分析机装有 CodeQL CLI 与 VS Code CodeQL 插件（数据库可用 `From a folder`/`From an archive` 加载；跨机分析时先 `codeql database bundle -o db.zip <db>` 打包）。
- 目标源码中有明确的外部输入函数与命令执行 sink；无源码函数（库函数）需另做建模。

## 利用步骤

1. 建立数据库：`codeql database create --language=cpp -c "make -f Makefile" ./codedb`；跨平台分析时 `codeql database bundle -o codedb.zip codedb` 后拷到分析机。
2. 用最小查询确认语法元素：`from FunctionCall fc select fc.getTarget().getQualifiedName(), fc`，点击结果列可跳转源码行。
3. 先写 sink 粗筛：`where fc.getTarget().getName().matches("system") and not fc.getArgument(0).isConstant()`，排除常量命令。
4. 升级污点查询：定义 `SystemCfg extends TaintTracking::Configuration`，`isSource` 匹配外部输入函数（如 `get_user_input_str()` 调用），`isSink` 用 `exists(FunctionCall call | sink.asExpr() = call.getArgument(0) and call.getTarget().getName() = "system")`。
5. 对包装函数：加 `predicate setWrapperSystemSink(FunctionCall fc, Expr e)`，在 where 中用 `(setWrapperSystemSink(...) or setSystemSink(...))` 合并 sink 集合。
6. 加 `isSanitizer`：`exists(FunctionCall fc | fc.getTarget().getName() = "clean_data" and globalValueNumber(fc.getArgument(0)) = globalValueNumber(nd.asExpr()))`，重跑确认 `call_system_safe_example` 从结果中消失。
7. 验证：对每个结果检查 source→sink 路径是否真实（`select source, sink` 返回 `PathNode`，可展开路径节点）。

## PoC

```ql
import cpp
import semmle.code.cpp.dataflow.TaintTracking
import semmle.code.cpp.valuenumbering.GlobalValueNumbering

class SystemCfg extends TaintTracking::Configuration {
  SystemCfg() { this = "SystemCfg" }

  override predicate isSource(DataFlow::Node source) {
    source.asExpr().(FunctionCall).getTarget().getName() = "get_user_input_str"
  }

  override predicate isSink(DataFlow::Node sink) {
    exists(FunctionCall call |
      sink.asExpr() = call.getArgument(0) and
      call.getTarget().getName() = "system"
    )
  }

  override predicate isSanitizer(DataFlow::Node nd) {
    exists(FunctionCall fc |
      fc.getTarget().getName() = "clean_data" and
      globalValueNumber(fc.getArgument(0)) = globalValueNumber(nd.asExpr())
    )
  }
}

from DataFlow::PathNode sink, DataFlow::PathNode source, SystemCfg cfg
where cfg.hasFlowPath(source, sink)
select source, sink
```

原文实测：不加 `isSanitizer` 时结果包含 `call_system_safe_example`（经过 `clean_data` 校验仍被报）；加入后只剩真实可控的 `call_system_example` 一类路径。

## 变体与关联

- **localTaint 快速版**：`TaintTracking::localTaint(source, sink)` 只适合单函数内验证 sink 可用；跨函数（包装函数、helper 拷贝）必漏。
- **额外传播边**：若污点经过未建模的函数（如无源码的 `custom_memcpy`）断流，参考外部函数建模卡（`isAdditionalTaintStep` 或补 `.qll` 模型）。
- **关联**：CodeQL Java 场景下有 `AdditionalTaintStep` 四类补边与 `isBarrier` 泛型净化卡；本卡是 C/C++ 源汇配置与 GVN 净化，机制不同。

## 检测与防御

- 本卡是扫描规则编写方法；对目标代码的修复建议：外部输入进入 `system`/`popen` 等命令执行函数前做白名单校验，优先改用参数化 API。
- 规则上线前用"已校验/未校验"双样本回归（如原文 `call_system_safe_example` 与 `call_system_example`），确认 sanitizer 命中正确、无漏报回归。
