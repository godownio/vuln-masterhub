---
id: code-analysis-sast-codeql-cpp-array-oob-offset-sink-sanitizer
title: CodeQL C/C++ 数组越界查询：ArrayExpr.getArrayOffset 作污点 sink，IfStmt 控制表达式经 globalValueNumber 作 isSanitizer 过滤边界检查
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: codeql-cpp-array-oob-offset-sink
tags:
- codeql
- sast
- taint-tracking
- cpp
- array-oob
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
  verified_at: '2026-11-17T23:56:46+08:00'
  notes: 已对照原文与截图09/10核对：ArrayExpr.getArrayOffset() 作 sink、read_byte 作 source、IfStmt.getControllingExpr().getAChild*()+globalValueNumber 作 sanitizer 与原文一致；array_oob/array_oob_2/no_array_oob 示例与查询3结果均见于原图。与命令注入卡为 related 非同链（sink 与 sanitizer 模型不同）。
url: /docs/code-analysis/static/sast/code-analysis-sast-codeql-cpp-array-oob-offset-sink-sanitizer/
draft: false
kb_aliases:
- CodeQL 数组越界查询
- ArrayExpr getArrayOffset
- getArrayBase
- CodeQL 越界索引污点
- IfStmt 边界检查净化
- CodeQL C++ OOB 规则
---

## 一句话结论

查 C/C++ 数组越界时，把"外部输入被用作数组下标"建模为污点流：`isSource` 定为取外部数据的函数调用（如 `read_byte()`），`isSink` 用 `exists(ArrayExpr ae | sink.asExpr() = ae.getArrayOffset())` 捕获数组访问的偏移表达式；对 `if (user >= sizeof(global_array)) return;` 这类边界检查，用 `IfStmt.getControllingExpr().getAChild*()` 配合 `globalValueNumber` 判断污点节点是否出现在 if 控制表达式中，作为 `isSanitizer` 剔除误报。`getArrayBase()` 可同时取出数组基地址，用于区分不同数组。

## 原理

- **漏洞模型**：数组访问 `global_array[user]` 由"基地址 + 偏移"组成，CodeQL 的 C/C++ 库用 `ArrayExpr` 表示数组访问，`getArrayOffset()` 返回偏移表达式、`getArrayBase()` 返回基地址表达式。只要外部数据流进偏移表达式，就可能越界（是否真越界取决于有无边界检查）。
- **source**：`source.asExpr().(FunctionCall).getTarget().getName() = "read_byte"`，即把"模拟读外部数据"的函数调用当作污点源；`.(FunctionCall)` 是 QL 的类型强制转换语法（类似 cast）。
- **sink**：`exists(ArrayExpr ae | sink.asExpr() = ae.getArrayOffset())`，任意数组访问的偏移节点都是 sink，不限定具体数组名；要缩小范围可加 `ae.getArrayBase().toString() = "global_array"` 之类的约束。
- **全局污点配置**：`class ArrayOOBCfg extends TaintTracking::Configuration`，查询用 `cfg.hasFlowPath(source, sink)`，`select source.getNode().asExpr().(FunctionCall).getEnclosingFunction(), source, sink` 输出所属函数与路径端点。
- **边界检查净化**：`IfStmt` 表示 if 语句，`getControllingExpr()` 取控制表达式；`getAChild*()` 递归枚举所有子表达式。若污点节点与 if 控制表达式某个子节点的值编号（`globalValueNumber`）相同，说明该数据参与了条件判断，视为已被校验。这是**粗粒度近似**：原文明确"简单认为用户输入进入 if 条件判断中就认为被正确校验"，条件本身是否真的能保证不越界需要人工复核，否则会漏报（例如错误的边界判断、`user < sizeof` 但数组是局部数组等语义差异）。
- **典型误报消解**：`no_array_oob()` 中 `if (user >= sizeof(global_array)) return;` 之后才访问数组，不加 sanitizer 会出现在结果里；加上 IfStmt 净化后从结果中消失，而 `array_oob()`、`array_oob_2()`（`global_array[user + 2]`）保留。

## 触发条件

- 已有 C/C++ CodeQL 数据库，CodeQL CLI + VS Code 插件可用。
- 源码中有明确的外部输入函数（或已知不可信来源的函数）与数组访问点，用于建立 source/sink。
- 研究目标是索引越界类缺陷，排除已确认安全的边界检查写法或人工确认的误报。

## 利用步骤

1. 先枚举数组访问，确认 QL 类型与字段：`from ArrayExpr ae select ae, ae.getArrayOffset(), ae.getArrayBase()`，观察偏移与基地址表达式形态。
2. 定义 `ArrayOOBCfg`：`isSource` 匹配外部输入函数调用；`isSink` 用 `ae.getArrayOffset()`。
3. 跑 `cfg.hasFlowPath(source, sink)`，确认能命中 `global_array[user] = 1` 一类代码。
4. 加入 `isSanitizer`：`exists(IfStmt ifs | globalValueNumber(ifs.getControllingExpr().getAChild*()) = globalValueNumber(nd.asExpr()))`，重新查询验证边界检查函数被过滤。
5. 对剩余结果人工核对：边界检查是否充分、数组大小与索引类型（有符号/无符号、截断）是否匹配，必要时细化 sink 约束（数组名、函数名）。

## PoC

```c
int global_array[40] = {0};

void array_oob()
{
    int user = read_byte();
    global_array[user] = 1;          // 命中
}

void no_array_oob()
{
    int user = read_byte();
    if (user >= sizeof(global_array))
        return;
    global_array[user] = 1;          // 加了 IfStmt sanitizer 后不报
}
```

```ql
import cpp
import semmle.code.cpp.dataflow.TaintTracking
import semmle.code.cpp.valuenumbering.GlobalValueNumbering

class ArrayOOBCfg extends TaintTracking::Configuration {
  ArrayOOBCfg() { this = "ArrayOOBCfg" }

  override predicate isSource(DataFlow::Node source) {
    source.asExpr().(FunctionCall).getTarget().getName() = "read_byte"
  }

  override predicate isSink(DataFlow::Node sink) {
    exists(ArrayExpr ae | sink.asExpr() = ae.getArrayOffset())
  }

  override predicate isSanitizer(DataFlow::Node nd) {
    exists(IfStmt ifs |
      globalValueNumber(ifs.getControllingExpr().getAChild*()) = globalValueNumber(nd.asExpr())
    )
  }
}

from DataFlow::PathNode sink, DataFlow::PathNode source, ArrayOOBCfg cfg
where cfg.hasFlowPath(source, sink)
select source.getNode().asExpr().(FunctionCall).getEnclosingFunction(), source, sink
```

## 变体与关联

- **sink 细化**：`getArrayOffset()` 不区分数组，可用 `ae.getArrayBase()`（变量名/类型）或所在函数名收紧；对 `array_oob_2` 的 `user + 2` 这类算术组合，污点会经算术表达式继续传播，无需额外建模。
- **sanitizer 变体**：把"参与 if 条件"换成更精确的判断（比较运算符、与数组长度常量比较、`switch`/`assert`），或配合 `globalValueNumber` 的等价类排除"校验的和用到的不是同一变量"。
- **关联**：同类 CodeQL 污点规则编写见命令注入卡；Java 场景的 `isBarrier`/`isSanitizerGuard` 机制可作对照。

## 检测与防御

- 规则侧：上线前用"有边界检查/无边界检查"成对样本回归，防止 sanitizer 过宽导致漏报；对每个保留结果人工确认。
- 代码侧：外部输入作索引前做范围校验（如 `if (user < 0 || user >= ARRAY_SIZE) return;`），并注意 `sizeof(global_array)` 在指针退化为指针时的陷阱（应使用 `sizeof(global_array)/sizeof(global_array[0])` 或显式常量）。
