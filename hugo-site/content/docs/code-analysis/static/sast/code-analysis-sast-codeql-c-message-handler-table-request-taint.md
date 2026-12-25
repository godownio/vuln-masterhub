---
id: code-analysis-sast-codeql-c-message-handler-table-request-taint
title: CodeQL 审计 C 消息协议处理函数：CommandHandlerTable/MessageHandlerFunction 表驱动建模作 source，DataFlow/TaintTracking 查数组偏移越界、未校验长度参数与减法下溢
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: codeql-c-message-handler-table-request-taint
tags:
- codeql
- sast
- taint-tracking
- dataflow
- cpp
- message-protocol
- handler-table
- array-oob
- integer-underflow
- sink-modeling
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1327
  verified_at: '2026-12-16T17:34:17+08:00'
  notes: 已对照 4601 原文全文与 img/01-05 逐项核对：CommandHandlerTable/MessageHandlerFunction QL（g_MessageCategoryTable getChild(1)→命令处理表→getChild(2) FunctionAccess→getTarget、getExpectedRequestLength 取 getChild(1)、getRequestDataPointer/getRequestLength 取第 0/1 参）与正文代码一致；img02 表结构（类别表→命令表：Command/Expected request length/Message handler function）对应；DataFlow::Configuration 的 isSource（handler pRequest 参数）、isSink（ArrayExpr.getArrayOffset）、isAdditionalFlowStep（终端 FieldAccess）、isBarrier（ConditionalStmt 控制表达式+CFG successor）与 img03/04 谓词表及数据流图一致；ArgumentMustBeCheckedFunctionCall（memcpy/_fmemcpy 第2参、CalculateChecksum 第1参）与正文一致；TaintTracking 的 SubExpr 左操作数 FieldAccess sink 一致（img05 谓词表）；数字 15 handler/18 越界、17 个未校验长度、2 handler 3 个减法下溢、共 33 个 handler 均与原文相符。标题/别名/正文无比赛名，无 sources 字段，domain=code-analysis 与 path 首段一致，无受影响版本。未运行 CodeQL。
url: /docs/code-analysis/static/sast/code-analysis-sast-codeql-c-message-handler-table-request-taint/
draft: false
kb_aliases:
- CodeQL 消息处理函数建模
- CommandHandlerTable QL
- MessageHandlerFunction
- 表驱动分发 CodeQL
- getRequestDataPointer
- ArgumentMustBeCheckedFunctionCall
- SubExpr 数组下溢 sink
- C 协议处理函数污点分析
---

## 一句话结论

面对表驱动分发的 C 消息协议（类别表→命令处理表→处理函数），先用 QL 类 `CommandHandlerTable`/`MessageHandlerFunction` 从 `g_MessageCategoryTable` 初始化器逐列解析出全部 handler，并把 handler 的 `pRequest` 指针参数（第 0 参）定义为 source；随后用 `DataFlow::Configuration` 以 `ArrayExpr.getArrayOffset()`、未校验长度参数（`memcpy`/`_fmemcpy` 第 2 参、`CalculateChecksum` 第 1 参）为 sink，终端 `FieldAccess` 补边、`ConditionalStmt` 控制表达式作 `isBarrier` 过滤边界检查；换 `TaintTracking::Configuration` 后追加 `SubExpr` 左操作数 sink 可挖出 `pTable1[index1 - 2]` 这类整数下溢。

## 原理

- **表驱动分发结构**：类别表 `MessageCategoryTable g_MessageCategoryTable[] = { { CMD_CATEGORY_BASE, g_CommandHandlers_Base }, … }`，每个命令处理表 `CommandHandlerTable g_CommandHandlers_Base[] = { { CMD_GET_COMPONENT_VER, sizeof(ComponentVerReq), GetComponentVer, … }, … }` 每行含命令号、期望请求长度、处理函数指针。`g_MessageCategoryTable` 的第 2 列（零索引 `getChild(1)`）是对命令处理表变量的引用；命令处理表每行的第 3 列（`getChild(2)`）是 `FunctionAccess`，其 `getTarget()` 就是 handler 函数。
- **QL 建模**：
  - `class CommandHandlerTable extends Variable`：`exists(Variable v | v.hasName("g_MessageCategoryTable") and this.getAnAccess() = v.getInitializer().getExpr().getAChild().getChild(1))`——取初始化器每个子项（行）的第 2 列引用，匹配到的变量即命令处理表。
  - `class MessageHandlerFunction extends Function`：成员 `Expr tableEntry`；特征谓词 `exists(CommandHandlerTable table | tableEntry = table.getInitializer().getExpr().getAChild()) and this = tableEntry.getChild(2).(FunctionAccess).getTarget()`；`getExpectedRequestLength()` 取 `tableEntry.getChild(1).getValue().toInt()`；`getRequestDataPointer()` 取 `this.getParameter(0)`，`getRequestLength()` 取 `this.getParameter(1)`（handler 统一签名 `int ExampleMessageHandler(UINT8 *pRequest, int RequestLength, UINT8 *pResponse)`）。
  - 优先级排序：`getADeclarationEntry().getCyclomaticComplexity()` 按圈复杂度降序列出 handler。
- **数据流配置**：`RequestDataFlowConfiguration extends DataFlow::Configuration`，查询 `any(RequestDataFlowConfiguration c).hasFlow(source, sink)`，用于承载 handler 请求指针到各类 sink 的污点流。
  - source：`any(MessageHandlerFunction mhf).getRequestDataPointer() = source.asParameter()`。
  - sink（数组越界）：`exists(ArrayExpr ae | ae.getArrayOffset() = sink.asExpr())`，即数组下标表达式被请求数据污染。
  - `isAdditionalFlowStep`：请求包指针被强转成消息结构体后，字段访问 `pMsgReq->aaa.bbb` 的终端 `FieldAccess` 才带污点——`exists(Expr e, FieldAccess fa | node1.asExpr() = e and node2.asExpr() = fa | fa.getQualifier*() = e and not (fa.getParent() instanceof FieldAccess))`，即 `a->b.c` 中数据从 `a` 流到终端字段 `c`。
  - `isBarrier`：若某个数据流节点的变量（含 `FieldAccess`，因其继承 `VariableAccess`）出现在某条件语句的控制表达式中（`node.asExpr().(VariableAccess).getTarget().getAnAccess() = condstmt.getControllingExpr().getAChild*()`），且该条件语句在控制流图上先于该节点（`condstmt.getASuccessor+() = node.asExpr()`），且节点不在条件表达式内部，则视为已被边界检查保护而截断。这样 `if (index2 >= 0 && index2 < PTABLE_SIZE) pTable2[index2]…` 被过滤，而 `pTable1[index1]` 保留。该条件启发式较粗，需人工核对检查是否真的充分。
- **长度参数 sink**：`class ArgumentMustBeCheckedFunctionCall extends FunctionCall`，`(this.getTarget().hasName("memcpy") and argToCheck = 2) or (this.getTarget().hasName("_fmemcpy") and argToCheck = 2) or (this.getTarget().hasName("CalculateChecksum") and argToCheck = 1)`，`getArgumentToCheck() = this.getArgument(argToCheck)`；把该参数节点作 sink 可找出未用 `RequestLength` 校验的长度参数（`CalculateChecksum` 返回缓冲区 CRC32 部分，可能把数据回显到响应里造成信息泄露）。
- **TaintTracking 变体与减法下溢**：`import semmle.code.cpp.dataflow.TaintTracking`，改继承 `TaintTracking::Configuration`，去掉手写 `isAdditionalFlowStep`、把 `isBarrier` 改名为 `isSanitizer`（内置传播覆盖更多值修改表达式）。新增 sink：数据必须是 `FieldAccess`，位于 `ArrayExpr.getArrayOffset().getAChild*()` 的 `SubExpr`（减法表达式）左操作数上——`exists(ArrayExpr ae, SubExpr s | sink.asExpr() instanceof FieldAccess and ae.getArrayOffset().getAChild*() = s and s.getLeftOperand().getAChild*() = sink.asExpr())`，即 `pTable1[(index1 - 2)]` 中 `index1` 受控时减 2 可下溢成极大下标。
- **效果**：原文在 Azure 嵌入式设备管理协议（400+ 消息类型）上，数组偏移 sink 在 15 个 handler 中定位 18 个越界读写；长度参数 sink 又暴露 17 个（多为越界读，后来证实会经响应消息泄露，另有 1 个越界写）；TaintTracking + SubExpr sink 在 2 个 handler 中再发现 3 个整数下溢；总计 33 个易受攻击的消息处理函数。

## 触发条件

- 目标为 C/C++ 固件或服务代码，外部入口是表驱动消息分发（类别表/命令表数组中存函数指针，handler 签名统一含请求指针与长度参数）。
- 已有 CodeQL C/C++ 数据库，可编写自定义 QL 类与 Configuration。
- 需要 `isBarrier`/`isSanitizer` 过滤已做边界检查的误报，并对结果人工复核。

## 利用步骤

1. 用 `CommandHandlerTable`/`MessageHandlerFunction` 枚举 handler，按 `getCyclomaticComplexity()` 降序排优先级。
2. 写 `DataFlow::Configuration`：source = handler 第 0 参；sink = `ArrayExpr.getArrayOffset()`；补终端 `FieldAccess` 的 `isAdditionalFlowStep`；加 `ConditionalStmt` 控制表达式 `isBarrier`。
3. 重跑确认 `if (index2 >= 0 && index2 < PTABLE_SIZE)` 的样本被过滤、`pTable1[index1]` 保留。
4. 把 sink 换成 `ArgumentMustBeCheckedFunctionCall`（`memcpy`/`_fmemcpy` 第 2 参、`CalculateChecksum` 第 1 参），找未校验长度参数。
5. 切到 `TaintTracking::Configuration`（去 `isAdditionalFlowStep`、`isBarrier`→`isSanitizer`），加 `SubExpr` 左操作数作数组偏移子表达式的 sink，找减法下溢。
6. 对每条结果人工确认请求数据可控性与读写方向（响应回显、写越界等）。

## PoC

```ql
class CommandHandlerTable extends Variable {
  CommandHandlerTable() {
    exists(Variable v | v.hasName("g_MessageCategoryTable")
      and this.getAnAccess() = v.getInitializer().getExpr().getAChild().getChild(1))
  }
}

class MessageHandlerFunction extends Function {
  Expr tableEntry;
  MessageHandlerFunction() {
    exists(CommandHandlerTable table |
      tableEntry = table.getInitializer().getExpr().getAChild())
    and this = tableEntry.getChild(2).(FunctionAccess).getTarget()
  }
  int getExpectedRequestLength() { result = tableEntry.getChild(1).getValue().toInt() }
  Parameter getRequestDataPointer() { result = this.getParameter(0) }
  Parameter getRequestLength() { result = this.getParameter(1) }
}
```

```ql
class RequestDataFlowConfiguration extends DataFlow::Configuration {
  RequestDataFlowConfiguration() { this = "RequestDataFlowConfiguration" }
  override predicate isSource(DataFlow::Node source) {
    any(MessageHandlerFunction mhf).getRequestDataPointer() = source.asParameter()
  }
  override predicate isSink(DataFlow::Node sink) {
    exists(ArrayExpr ae | ae.getArrayOffset() = sink.asExpr())
  }
  override predicate isAdditionalFlowStep(DataFlow::Node node1, DataFlow::Node node2) {
    exists(Expr e, FieldAccess fa |
      node1.asExpr() = e and node2.asExpr() = fa |
      fa.getQualifier*() = e and not (fa.getParent() instanceof FieldAccess))
  }
  override predicate isBarrier(DataFlow::Node node) {
    exists(ConditionalStmt condstmt |
      node.asExpr().(VariableAccess).getTarget().getAnAccess()
        = condstmt.getControllingExpr().getAChild*()
      and condstmt.getASuccessor+() = node.asExpr()
      and not (node.asExpr() = condstmt.getControllingExpr().getAChild*()))
  }
}
from DataFlow::Node source, DataFlow::Node sink
where any(RequestDataFlowConfiguration c).hasFlow(source, sink)
select "Data flow from $@ to $@", source, sink
```

```ql
class ArgumentMustBeCheckedFunctionCall extends FunctionCall {
  int argToCheck;
  ArgumentMustBeCheckedFunctionCall() {
    (this.getTarget().hasName("memcpy") and argToCheck = 2) or
    (this.getTarget().hasName("_fmemcpy") and argToCheck = 2) or
    (this.getTarget().hasName("CalculateChecksum") and argToCheck = 1)
  }
  Expr getArgumentToCheck() { result = this.getArgument(argToCheck) }
}
// isSink 改为：
override predicate isSink(DataFlow::Node sink) {
  exists(ArgumentMustBeCheckedFunctionCall fc | fc.getArgumentToCheck() = sink.asExpr())
}
```

```c
int ExampleMessageHandler(UINT8 *pRequest, int RequestLength, UINT8 *pResponse)
{
    ExampleMessageRequest* pMsgReq = (ExampleMessageRequest *)pRequest;
    int index1 = pMsgReq->index1;
    pTable1[index1].field1 = pMsgReq->value1;            // 越界 sink（无检查）
    memcpy(pResponse, pMsgReq->data, pMsgReq->len);     // 未校验长度参数 sink
    pTable1[(index1 - 2)].field1 = pMsgReq->value1;     // 减法下溢 sink（TaintTracking）
}
```

## 变体与关联

- 数组越界的另一写法（`read_byte()` 作 source、`IfStmt` 控制表达式经 `globalValueNumber` 作 `isSanitizer`）见 [[code-analysis-sast-codeql-cpp-array-oob-offset-sink-sanitizer]]；本卡针对表驱动协议 handler 建模与 CFG 前置条件 `isBarrier`，属同 sink 不同 source/净化机制，可对照。
- 同系列 C/C++ 规则写法：[[code-analysis-sast-codeql-cpp-system-command-injection-taint]]、[[code-analysis-sast-codeql-cpp-external-function-taint-model]]、[[code-analysis-sast-codeql-cpp-refcount-imbalance-ifstmt-pattern]]。
- 路径遍历类 sink 与跨消息断链兜底见 [[code-analysis-sast-codeql-c-cross-message-path-traversal-callgraph]]。
- 边界：`isBarrier` 只看"变量出现在先于 sink 的条件表达式里"，不验证比较方向与边界常量，可能放过错误校验而漏报；`CalculateChecksum` 等自定义函数名需按目标代码库替换。

## 检测与防御

- 协议实现侧：所有消息 handler 进入后先按 `getExpectedRequestLength()`/`RequestLength` 校验长度字段再用于 `memcpy`/校验和；数组索引做 `>= 0` 与上界双检查，减法索引先判下界或改用无符号前验证，防止 `x - 2` 下溢。
- 规则侧：把 handler 表建模与上述三类 sink 做成固定 CodeQL 套件，纳入固件/协议代码 CI；每次结果人工复核边界检查是否真实有效。
