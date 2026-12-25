---
id: code-analysis-sast-semmle-ql-js-reentrancy-uaf-typedarraybuffer
title: Semmle QL 控制流+调用图查询：JS 重入到 UAF——GetTypedArrayBuffer 取的指针在调用了可达 MethodCallToPrimitive 的 Chakra 函数之后仍被使用（Edge/Chakra）
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: semmle-ql-js-reentrancy-uaf-typedarraybuffer
tags:
- semmle
- ql
- codeql
- sast
- cpp
- uaf
- reentrancy
- chakra
- edge
- control-flow
- call-graph
- variant-analysis
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1438
  verified_at: '2026-12-20T19:32:47+08:00'
  notes: 已对照原文核对：TypedArrayBufferPointer/mayExecJsFunction/MayExecJsCall 与三段控制流查询及 JS valueOf 重入 PoC 与原文一致（calls+/getASuccessor+ 传递闭包说明正确）；未运行 QL/JS
url: /docs/code-analysis/static/sast/code-analysis-sast-semmle-ql-js-reentrancy-uaf-typedarraybuffer/
draft: false
kb_aliases:
- JS 重入 UAF
- GetTypedArrayBuffer
- MethodCallToPrimitive
- Chakra 重入
- valueOf 重入
- QL calls+ 传递闭包
- getASuccessor+ 控制流
- Edge UAF 变体分析
---

## 一句话结论

浏览器引擎的 native 函数常先取 JS 传入对象的内部指针（如 `Jscript::GetTypedArrayBuffer(args[1], &pBuffer, &bufferSize)`），再调其它 Chakra API 做类型转换（如 `Jscript::VarToInt(args[2], &someValue)`）；若后者会回调 JS（`valueOf`/`toString` 等在 `MethodCallToPrimitive` 路径上），攻击者可在回调里把 buffer neuter 并触发 GC 释放它，函数随后再用 `pBuffer` 即 UAF（Edge/Chakra 的真实漏洞）。用 Semmle QL 定义 `TypedArrayBufferPointer`（GetTypedArrayBuffer 第 2 个实参取地址再解引用）与 `MayExecJsCall`（调用图 `calls+` 传递闭包可达 `MethodCallToPrimitive` 的函数），在控制流上找「定义 →(getASuccessor+)→ 可重入调用 →(getASuccessor+)→ 使用」三段链，原文用该查询找到原始漏洞的 4 个变体（均为紧急漏洞）。

## 原理

- **漏洞模式**：native 函数从第一个 JS 参数取 TypedArray 的指针（`GetTypedArrayBuffer(args[1], &pBuffer, &bufferSize)`）；再从第二参数取整数（`VarToInt(args[2], &someValue)`）——`VarToInt` 这类转换会调用 JS 的 `valueOf`；JS 侧 `param.valueOf = function(){ neuter(buf); gc(); return 0; }` 在回调里释放 buffer；`VarToInt` 返回后 `doSomething(pBuffer, bufferSize)` 使用已释放内存 → UAF。
- **QL：指针定义类**：`TypedArrayBufferPointer extends Expr`，特征谓词 `exists(Call c | c.getTarget().getName() = "GetTypedArrayBuffer" and this = c.getArgument(1).(AddressOfExpr).getOperand())`——`getArgument` 从 0 开始，1 是第二个实参（`&pBuffer`），取地址表达式（AddressOfExpr）的操作数即 `pBuffer`。
- **QL：可重入调用类**：`mayExecJsFunction(Function f)` 递归调用图：`exists(Function g | f.calls+(g) and g.hasName("MethodCallToPrimitive"))`——`calls+` 是传递闭包（沿调用图无限展开直到命中）；`MayExecJsCall extends FunctionCall` 匹配调用了上述函数的调用。
- **QL：控制流三段链**：`from TypedArrayBufferPointer def, MayExecJsCall call, VariableAccess use, Variable v where v.getAnAccess() = def and v.getAnAccess() = use and def.getASuccessor+() = call and call.getASuccessor+() = use`——`getASuccessor+()` 沿控制流取后续节点，`def →…→ call →…→ use` 即「取指针之后、使用之前，中间调用了可执行 JS 的函数」。
- **原文查询代码**：

```ql
class TypedArrayBufferPointer extends Expr {
    TypedArrayBufferPointer() {
        exists(Call c | c.getTarget().getName() = "GetTypedArrayBuffer" and
               this = c.getArgument(1).(AddressOfExpr).getOperand())
    }
}

// examine call graph to match any function that may eventually call MethodCallToPrimitive
predicate mayExecJsFunction(Function f) {
    exists(Function g | f.calls+(g) and g.hasName("MethodCallToPrimitive"))
}

// this defines a call to any of the above functions
class MayExecJsCall extends FunctionCall {
    MayExecJsCall() {
        mayExecJsFunction(this)
    }
}

from TypedArrayBufferPointer def, MayExecJsCall call, VariableAccess use, Variable v
where v.getAnAccess() = def
  and v.getAnAccess() = use
  and def.getASuccessor+() = call
  and call.getASuccessor+() = use
select use,
    "Call to " + call + " between definition " + def + " and use " + use
```

## 触发条件

- 目标为 C++/native 浏览器引擎代码（原文 Chakra/Edge）并有 QL 快照数据库；
- 函数从 JS 参数取得内部指针/缓冲区地址，之后、使用前调用了会回调 JS 的 API（调用图可达 `MethodCallToPrimitive`）；
- JS 侧可通过 `valueOf` 等回调释放/neuter 已取到的对象，并触发 GC。

## 利用步骤

1. 根因：重入 UAF——取指针与使用之间存在可重入调用。
2. 写 `TypedArrayBufferPointer`（GetTypedArrayBuffer 第 2 实参）、`mayExecJsFunction`（`calls+` 到 MethodCallToPrimitive）、`MayExecJsCall` 与三段控制流查询。
3. 在快照上运行查询，得到「定义—可重入调用—使用」候选。
4. 人工复核 JS 重入点能否被攻击者触发；JS 侧用 `valueOf` + `neuter(buf)`/`gc()` 验证。
5. 原文结果：发现原始漏洞的 4 个变体，均为紧急漏洞。

## PoC

JS 侧（原文示意）：

```js
var buf = new ArrayBuffer(length);
var arr = new Uint8Array(buf);

var param = {}
param.valueOf = function() {
    /* free `buf`
       (code to actually do this would be defined elsewhere) */
    neuter(buf);  // neuter `buf` by e.g. posting it to a web worker
    gc();         // trigger garbage collection
    return 0;
};

vulnerableFunction(arr, param);
```

native 漏洞函数示意（原文）：`Jscript::GetTypedArrayBuffer(args[1], &pBuffer, &bufferSize);` … `Jscript::VarToInt(args[2], &someValue);` … `doSomething(pBuffer, bufferSize);`。

## 变体与关联

- 变体：其它「取内部指针 → 可重入 → 再用」的 API 对（替换 GetTypedArrayBuffer 名称或按参数位置）；调用图条件可改成其它重入入口（如会调用 JS 函数指针表的 API）；Part 2 预告的数据流/污点追踪是其自然延伸。
- 关联卡：[[code-analysis-vuln-discovery-pattern-javascript-getter-reentrancy-uaf-pdf-api]]（JS getter 重入 UAF 模式，另一个产品）、[[code-analysis-cve-2018-8460-ie-csstext-reentrancy-double-free]]（IE 重入 double free）。
- 边界：`getASuccessor+` 是控制流的保守近似；`calls+` 依赖调用图精度（虚调用/间接调用可能漏）；需人工确认重入可达。

## 检测与防御

- 检测：用上述 QL 查询/控制流分析找「取指针后跨可重入调用」的链；代码审查关注从 JS 取指针后调用 Chakra API 的位置。
- 防御：取指针与使用之间避免调用可重入 JS 的 API；必须调用时先不持有裸指针（重新获取或引用计数保护）；对回调后失效的对象做检查。
