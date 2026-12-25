---
id: code-analysis-sast-codeql-cpp-external-function-taint-model
title: CodeQL C/C++ 外部函数污点建模两法：isAdditionalTaintStep 自定义参数到参数传播，或复制 Memcpy.qll 改函数名并在 Models.qll 导入
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: codeql-cpp-external-function-taint-model
tags:
- codeql
- sast
- taint-tracking
- cpp
- model
- dataflow
- additional-taint-step
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V935
  verified_at: '2026-11-17T23:56:51+08:00'
  notes: 已对照原文与截图12/13核对：isAdditionalTaintStep（pred=fc.getArgument(1)、succ.asDefiningArgument()=fc.getArgument(0)）、复制 Memcpy.qll 为 CustomMemcpy.qll 改类名与 hasName(["custom_memcpy"])（第19行）、Models.qll 第27行 private import implementations.CustomMemcpy 均与原文/截图一致。与两 Java 补模型卡（TaintPreservingCallable/dataExtensions、AdditionalTaintStep 四类补边）语言/API/文件级机制不同，dedup_review 成立。
url: /docs/code-analysis/static/sast/code-analysis-sast-codeql-cpp-external-function-taint-model/
draft: false
kb_aliases:
- CodeQL 外部函数建模
- custom_memcpy 污点
- 无源码库函数建模
- Memcpy.qll 改造
- Models.qll 导入
- asDefiningArgument
- isAdditionalTaintStep C++
---

## 一句话结论

CodeQL 污点跟踪遇到无源码函数（如封装了 `memcpy` 的 `custom_memcpy`）会因不认识传播规则而断流；两种补法：一是重写 `isAdditionalTaintStep(pred, succ)`，用 `pred.asExpr() = fc.getArgument(1)` + `succ.asDefiningArgument() = fc.getArgument(0)` 声明"第 1 实参污点流入第 0 形参（目标缓冲区）"；二是复制标准库 `Memcpy.qll` 为 `CustomMemcpy.qll`，把类里的 `hasName` 改为自定义函数名，再在 `Models.qll` 加 `private import implementations.CustomMemcpy`，让整个污点引擎把该函数当 `memcpy` 处理。

## 原理

- **断流原因**：静态污点引擎的默认传播规则只覆盖赋值、返回、常见标准库函数（`memcpy`/`strcpy` 等在 `semmle.code.cpp.models` 里有模型）。当数据流入没有源码或没有模型的函数（如 `int custom_memcpy(char *dst, char *src, int sz);`），引擎不知道参数间的数据关系，路径在调用处断开，导致漏报。
- **方式一：查询内自定义传播**：`TaintTracking::Configuration` 提供 `isAdditionalTaintStep(DataFlow::Node pred, DataFlow::Node succ)`，返回 true 表示污点从 `pred` 流向 `succ`。对拷贝函数，`pred.asExpr() = fc.getArgument(1)`（src 实参）、`succ.asDefiningArgument() = fc.getArgument(0)`（dst 实参对应的形参定义节点）——`asDefiningArgument()` 把调用实参映射到被调函数的参数定义点，表示"调用后 dst 指向的内容被污染"。注意方向：如果写成实参到实参，引擎不会把污染继续传到 dst 的后续使用。
- **方式二：补标准库模型**：CodeQL 的 C/C++ 模型库在 `cpp/ql/src/semmle/code/cpp/models/implementations/` 下（`Memcpy.qll`、`Memset.qll`、`Strcpy.qll` 等），`Memcpy.qll` 里定义 `class MemcpyFunction extends ArrayFunction, DataFlowFunction, SideEffectFunction`，构造函数中用 `this.hasName("memcpy")` 等名称匹配。复制该文件为 `CustomMemcpy.qll`、改类名与 `hasName(["custom_memcpy"])`，再在 `Models.qll` 的 import 列表末尾加入 `private import implementations.CustomMemcpy`，模型即全局生效（优于在单个查询里重复写 step，适合团队共享）。
- **代价与边界**：`isAdditionalTaintStep` 是查询级、全局生效（在该 Configuration 内），边写宽了误报增多；改标准库 ql 需要本地 checkout `vscode-codeql-starter` 带的 ql 库，升级 CodeQL 版本时会与上游文件冲突，需重新合并。两种方式都只建模"参数到参数/参数到返回值"的已知语义，函数内部真实行为（如 src/dst 重叠、部分拷贝）不被验证。

## 触发条件

- 已有 C/C++ CodeQL 数据库，污点查询在已知可达链上却查不到结果，且数据流经过无源码/未建模函数。
- CodeQL CLI + vscode-codeql-starter（方式二需要 ql 标准库源码目录 `cpp/ql/src/semmle/...`）。

## 利用步骤

1. 先跑未建模查询，确认 `custom_memcpy(tmp, user, strlen(user))` 之后到 `system(tmp)` 的链断开。
2. 方式一：在 Configuration 中重写 `isAdditionalTaintStep`，写 `exists(FunctionCall fc | pred.asExpr() = fc.getArgument(1) and fc.getTarget().getName() = "custom_memcpy" and succ.asDefiningArgument() = fc.getArgument(0))`，重跑查询确认链连通。
3. 方式二：在 ql 库 `implementations` 目录复制 `Memcpy.qll` -> `CustomMemcpy.qll`，改类名（`CustomMemcpyFunction`）与构造函数 `this.hasName(["custom_memcpy"])`；保留原有 `ArrayFunction`/`DataFlowFunction`/`SideEffectFunction` 继承与 `getDest`/`getSource` 等方法。
4. 在 `models/Models.qll` 增加 `private import implementations.CustomMemcpy`，保存后重跑查询。
5. 用"建模前漏报、建模后命中"的成对样本回归，确认无意外路径；再对同类封装（`my_memcpy`、`copy_buf`）批量复制模型。

## PoC

```c
int custom_memcpy(char *dst, char *src, int sz);   // 无源码封装 memcpy

int call_our_wrapper_system_custom_memcpy_example()
{
    char *user = get_user_input_str();
    char *tmp = malloc(strlen(user) + 1);
    custom_memcpy(tmp, user, strlen(user));        // 未建模时污点在此断流
    our_wrapper_system(tmp);                       // 期望命中
    return 1;
}
```

```ql
// 方式一：查询内补传播边
override predicate isAdditionalTaintStep(DataFlow::Node pred, DataFlow::Node succ) {
  exists(FunctionCall fc |
    pred.asExpr() = fc.getArgument(1) and fc.getTarget().getName() = "custom_memcpy"
    and succ.asDefiningArgument() = fc.getArgument(0)
  )
}
```

```ql
// 方式二：CustomMemcpy.qll（复制自 Memcpy.qll 后改名）
private class CustomMemcpyFunction extends ArrayFunction, DataFlowFunction, SideEffectFunction {
  CustomMemcpyFunction() {
    this.hasName(["custom_memcpy"])
  }
  // getDest / getSource 等方法沿用 Memcpy.qll
}
```

```ql
// models/Models.qll 末尾加入
private import implementations.CustomMemcpy
```

## 变体与关联

- **常见可建模函数**：内存拷贝（`memcpy`/`memmove` 封装）、字符串拼接（`strcat`/`sprintf` 封装）、解析器输出（`json_parse` 把输入解析到结构体）、加解密（输出缓冲区依赖输入）。
- **关联**：Java 场景有 `TaintPreservingCallable` 与 `dataExtensions` 库模型卡（`code-analysis-sast-codeql-custom-taint-steps`）与 `AdditionalTaintStep` 四类补边卡（`code-analysis-sast-codeql-additionaltaintstep-partialflow-path-injection`）；本卡是 C/C++ 的两种具体方式，注意 `asDefiningArgument` 的映射语义在 Java 版中不存在。
- **边界**：改标准库 ql 的模型随 CodeQL 版本升级需要跟进；查询级 `isAdditionalTaintStep` 只在当前 Configuration 生效，跨查询共享需抽成库。

## 检测与防御

- 规则侧：建模后用非污点控制样本回归，避免把整类函数误当拷贝函数导致误报；模型文件纳入版本管理并与 CodeQL 版本对齐。
- 代码侧：对外部/库函数的参数约定给出注解或包装层，便于静态分析器识别；对不可信输入先做长度与边界校验再进入拷贝/拼接。
