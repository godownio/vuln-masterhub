---
id: code-analysis-sast-codeql-cpp-refcount-imbalance-ifstmt-pattern
title: CodeQL C/C++ 引用计数缺陷结构查询：FunctionCall 派生类标记 ref_get/ref_put + IfStmt 子类匹配提前 return 未释放与条件分支重复释放
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: codeql-cpp-refcount-imbalance-ifstmt-pattern
tags:
- codeql
- sast
- cpp
- refcount
- memory-safety
- ast-pattern
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V935
  verified_at: '2026-11-17T23:56:48+08:00'
  notes: 已对照原文与截图11核对：RefGetFunctionCall/RefPutFunctionCall 派生类、EvilIfStmt 两种结构模式（return块无ref_put / ref_put块无return）、getAChild*/getEnclosingBlock 用法与原文代码一致，查询实测命中 ref_bug_else 与 ref_leak。与 fortify-controlflow-refcount-rule 为不同工具与范式（new 非重复）。
url: /docs/code-analysis/static/sast/code-analysis-sast-codeql-cpp-refcount-imbalance-ifstmt-pattern/
draft: false
kb_aliases:
- CodeQL 引用计数查询
- ref_get ref_put 规则
- EvilIfStmt 模式
- 提前 return 引用泄漏
- 重复 ref_put
- CodeQL 结构模式匹配
---

## 一句话结论

引用计数类缺陷（提前 return 漏释放、条件分支重复释放）可以用 CodeQL 的结构模式查询而不是污点跟踪来挖：先用 `class RefGetFunctionCall extends FunctionCall`/`RefPutFunctionCall` 把 `ref_get`/`ref_put` 调用标记成特定类型，再定义 `EvilIfStmt extends IfStmt`，用 `this.getAChild*() = ReturnStmt` 且该 return 所在基本块内不存在 `ref_put` 匹配"泄漏"模式；反向用 `this.getAChild*() = RefPutFunctionCall` 且同块无 `return` 匹配"重复释放"模式，最后把命中 IfStmt 与同函数内的 `ref_get` 关联输出。

## 原理

- **QL 类的模式匹配能力**：QL 允许用带构造函数的 `class X extends Y` 定义"满足条件的子类型"。`RefPutFunctionCall() { this.getTarget().getName() = "ref_put" }` 把调用目标名为 `ref_put` 的所有 `FunctionCall` 归入该类，后续即可把整个类当作谓词使用。
- **`getAChild*()` 递归子节点**：`this.getAChild*() = rs` 表示 IfStmt 的任意深度子节点中存在 `ReturnStmt`，即"这个 if 结构里有 return 分支"。
- **泄漏模式（漏洞一）**：`not exists(RefPutFunctionCall rpfc | rpfc.getEnclosingBlock() = rs.getEnclosingBlock())`——return 语句所在块中没有 `ref_put` 调用。结合 `ref_get(ref)` 在同一函数中（`eifs.getEnclosingFunction() = rgfc.getEnclosingFunction()`），即"取引用后在某个分支提前返回而没有释放"。
- **重复释放模式（漏洞二）**：`exists(RefPutFunctionCall rpfc | this.getAChild*() = rpfc and not exists(ReturnStmt rs | rpfc.getEnclosingBlock() = rs.getEnclosingBlock()))`——某个 if 分支内调用了 `ref_put`，但该分支没有 return 终止，函数继续走到外部再次 `ref_put`，引用计数被减两次。
- **为什么用结构模式而非污点**：引用计数缺陷不是"数据从 A 流到 B"，而是"控制流路径上缺失/多余某次调用"，`RefGetFunctionCall`/`RefPutFunctionCall` + `IfStmt`/`ReturnStmt`/`getEnclosingBlock` 的结构关系正好表达该语义。
- **局限**：只按函数名 `ref_get`/`ref_put` 匹配，需按目标项目替换命名（如 `g_object_ref`/`g_object_unref`、`kref_get`/`kref_put`）；对循环、goto、多 return 交织的复杂控制流会漏报或误报，结果需人工确认。

## 触发条件

- 已有 C/C++ CodeQL 数据库（CodeQL CLI + VS Code 插件）。
- 目标代码使用成对的引用计数 API（名称可枚举），且缺陷模式是"函数内取引用 + 条件分支控制释放"。
- 查询为本地自定义规则，可按项目调整函数名与类名。

## 利用步骤

1. 先确认 API 名称与出现形态：用 `from FunctionCall fc where fc.getTarget().getName().matches("%ref%") select fc` 枚举候选。
2. 定义 `RefGetFunctionCall`/`RefPutFunctionCall` 两个 FunctionCall 派生类。
3. 写第一个 `EvilIfStmt`（return 前无 ref_put），`from RefGetFunctionCall rgfc, EvilIfStmt eifs where eifs.getEnclosingFunction() = rgfc.getEnclosingFunction()` 查询泄漏模式。
4. 写第二个 `EvilIfStmt`（分支内 ref_put 且无 return），单独查询重复释放模式；注意两个类同名 `EvilIfStmt` 需分文件或改名（如 `EvilReturnIfStmt`/`EvilPutIfStmt`）避免冲突。
5. 对每个命中人工检查控制流：是否有 goto、异常路径、外层调用者补释放等补偿逻辑；确认后再报。
6. 可扩展：把 `ref_get`/`ref_put` 数量配对、循环内重复 get 等模式继续加子类规则。

## PoC

```c
int ref_leak(int *ref, int a, int b)
{
    ref_get(ref);                 // 取引用
    if (a == 2) {
        puts("error 2");
        return -1;                // 提前返回，未 ref_put -> 泄漏模式命中
    }
    ref_put(ref);
    return 0;
}

int ref_dec_error(int *ref, int a, int b)
{
    ref_get(ref);
    if (a == 2) {
        puts("ref_dec_error 2");
        ref_put(ref);             // 分支内释放但没 return
    }
    ref_put(ref);                 // 再次释放 -> 重复释放模式命中
    return 0;
}
```

```ql
import cpp

class RefGetFunctionCall extends FunctionCall {
  RefGetFunctionCall() { this.getTarget().getName() = "ref_get" }
}

class RefPutFunctionCall extends FunctionCall {
  RefPutFunctionCall() { this.getTarget().getName() = "ref_put" }
}

// 模式一：if 内 return 的块中没有 ref_put
class EvilReturnIfStmt extends IfStmt {
  EvilReturnIfStmt() {
    exists(ReturnStmt rs |
      this.getAChild*() = rs and
      not exists(RefPutFunctionCall rpfc | rpfc.getEnclosingBlock() = rs.getEnclosingBlock())
    )
  }
}

// 模式二：if 内 ref_put 的块中没有 return
class EvilPutIfStmt extends IfStmt {
  EvilPutIfStmt() {
    exists(RefPutFunctionCall rpfc |
      this.getAChild*() = rpfc and
      not exists(ReturnStmt rs | rpfc.getEnclosingBlock() = rs.getEnclosingBlock())
    )
  }
}

from RefGetFunctionCall rgfc, EvilReturnIfStmt eifs
where eifs.getEnclosingFunction() = rgfc.getEnclosingFunction()
select eifs.getEnclosingFunction(), eifs
```

原文实测：泄漏模式查询在示例代码上命中 `ref_leak` 一类函数，并给出 if 语句位置。

## 变体与关联

- **API 映射**：Linux 内核 `kref_get/kref_put`、GLib `g_object_ref/g_object_unref`、COM `AddRef/Release` 等成对 API 可套用同一结构。
- **扩展模式**：`ref_get` 后所有路径都必须 `ref_put`（用 `CFG` 可达性判断）、循环内 `ref_get` 无对应 `ref_put`、`ref_put` 后又使用对象（use-after-free 组合）。
- **关联**：属于 AST/结构模式类查询，与污点跟踪类 CodeQL 卡（命令注入、数组越界）互补；Java 场景的 CodeQL 结构查询卡可作对照。

## 检测与防御

- 规则侧：把函数名做成可配置集合；对命中函数人工审计控制流，排除 goto/异常/外层补释放后再报。
- 代码侧：统一用"获取即初始化"或作用域守卫（如 `g_autoptr`、`kref` 封装）保证每条路径成对释放；把提前 return 改为统一 cleanup 出口。
