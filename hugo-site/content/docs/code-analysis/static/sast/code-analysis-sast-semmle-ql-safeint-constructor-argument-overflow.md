---
id: code-analysis-sast-semmle-ql-safeint-constructor-argument-overflow
title: Semmle QL 变体分析：SafeInt<int>(x + y) 先溢出后构造——自定义 SafeInt / PotentialOverflow 递归 QL 类匹配「潜在溢出表达式的父节点是 SafeInt 构造函数调用」
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: semmle-ql-safeint-constructor-argument-overflow
tags:
- semmle
- ql
- codeql
- sast
- cpp
- safeint
- integer-overflow
- variant-analysis
- vulnerability-discovery
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1438
  verified_at: '2026-12-20T19:32:45+08:00'
  notes: 已对照原文核对：SafeInt/PotentialOverflow 自定义类与最终查询与原文逐字一致，SafeInt<int>(x+y) 先溢出后构造的原理与原文一致；未运行 QL
url: /docs/code-analysis/static/sast/code-analysis-sast-semmle-ql-safeint-constructor-argument-overflow/
draft: false
kb_aliases:
- SafeInt 误用
- SafeInt<int>(x + y)
- SafeInt 构造参数溢出
- QL 自定义类 extends
- PotentialOverflow
- safeint-constructor-argument-overflow
- Semmle QL 查询
---

## 一句话结论

SafeInt 的正确用法是先把每个操作数包进 SafeInt 再运算（`SafeInt<int>(x) + y`），由 SafeInt 的运算符重载检测溢出并抛异常；若写成 `z = SafeInt<int>(x + y)`，`x + y` 在构造之前已按 int 计算（可能已溢出），SafeInt 只能看到回绕后的值。用 Semmle QL 自定义类（`SafeInt extends Type` + 递归的 `PotentialOverflow extends Expr`）匹配「潜在溢出表达式的父节点是某个 SafeInt 构造函数的调用」即可跨代码库找出这种误用的变体（原文把它用于 Windows 组件，得到多个可操作结果）。

## 原理

- **正确 vs 误用**：`z = SafeInt<int>(x) + y;`（正确）——操作数先包成 SafeInt，`operator+` 内检查溢出；`z = SafeInt<int>(x + y);`（误用）——`x + y` 先在普通 int 上相加（可能溢出/未定义），溢出发生在 SafeInt 生效之前。
- **QL：自定义类 + 特征谓词**：QL 类用 `extends` 继承内置类并写一个特征谓词指定匹配哪些实体。`SafeInt extends Type`：`this.getUnspecifiedType().getName().matches("SafeInt<%")`——匹配 `SafeInt<...>` 模板实例化类型（`getUnspecifiedType()` 忽略 `const` 等类型标识符）。
- **QL：PotentialOverflow 递归定义**：二元算术（`BinaryArithmeticOperation`）除除/取余（`DivExpr`/`RemExpr`）外都可能溢出；一元算术（`UnaryArithmeticOperation`）除一元加（`UnaryPlusExpr`）外都可能溢出；再递归：被排除运算的操作数本身是 PotentialOverflow 时整体也算（如 `(x+1)/y` 中的 `x+1`）。
- **QL：关联两个类**：`po.getParent().(Call).getTarget().(Constructor).getDeclaringType() = si`——潜在溢出表达式 po 的父节点是一次调用（内联强制转换 `.(Call)`），该调用目标是构造函数（`.(Constructor)`），构造函数声明类型是 SafeInt。
- **原文查询代码**：

```ql
class SafeInt extends Type {
  SafeInt() {
    this.getUnspecifiedType().getName().matches("SafeInt<%")
  }
}

class PotentialOverflow extends Expr {
  PotentialOverflow() {
    (this instanceof BinaryArithmeticOperation    // match   x+y x-y x*y
       and not this instanceof DivExpr            // but not x/y
       and not this instanceof RemExpr)           //      or x%y

    or (this instanceof UnaryArithmeticOperation  // match   x++ x-- ++x --x -x
          and not this instanceof UnaryPlusExpr)  // but not +x

    // recursive definitions to capture potential overflow in
    // operands of the operations excluded above
    or this.(BinaryArithmeticOperation).getAnOperand() instanceof PotentialOverflow
    or this.(UnaryPlusExpr).getOperand() instanceof PotentialOverflow
  }
}

from PotentialOverflow po, SafeInt si
where po.getParent().(Call).getTarget().(Constructor).getDeclaringType() = si
select 
    po, 
    po + " may overflow before being converted to " + si
```

## 触发条件

- C/C++ 代码使用了 Microsoft SafeInt 模板类并有 QL 快照数据库；
- 存在 `SafeInt<T>(expr)` 形式的构造函数调用，且实参表达式含二进制/一元算术（未被先包成 SafeInt）。

## 利用步骤

1. 从已知隐患抽象模式：SafeInt 构造实参的表达式在构造前已按普通类型求值。
2. 写 SafeInt 类型类与 PotentialOverflow 递归类（排除 DivExpr/RemExpr/UnaryPlusExpr 并递归其操作数）。
3. 查询 `po.getParent().(Call).getTarget().(Constructor).getDeclaringType() = si`，运行得到候选列表。
4. 人工复核：是否真的会在转换前溢出、类型宽度等。

## PoC

见上「原理」中的原文 QL 类与查询（跨多个代码库给出可操作结果）。

## 变体与关联

- 变体：`SafeInt<T> v = x + y;` 这类隐式转换/初始化（父节点可能是赋值或初始化而非 Call，需要调整匹配）；递归定义保证 `(x+1)/y` 等操作数中的溢出也被抓到。
- 关联卡：[[code-analysis-sast-semmle-ql-integral-promotion-overflow-check]]（同文另一 QL 查询卡）、[[code-analysis-sast-codeql-cpp-refcount-imbalance-ifstmt-pattern]]、[[code-analysis-sast-codeql-bcopy-mbuf-data-guarded-size-predicate]]（同路径 CodeQL/QL 查询卡）。
- 边界：查询未做类型宽度/有无符号判断，需人工复核；SafeInt 类型名匹配依赖 `SafeInt<` 前缀。

## 检测与防御

- 修复：把操作数分别包成 SafeInt 再运算（`SafeInt<int>(x) + y`），或在构造前先做宽度检查。
- 检测：用上述 QL 查询/代码审查扫描 `SafeInt<T>(算术表达式)` 形式；对乘积、加法等高风险表达式做重点检查。
