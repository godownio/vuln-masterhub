---
id: code-analysis-sast-semmle-ql-integral-promotion-overflow-check
title: Semmle QL 变体分析：无符号窄类型加法溢出检查 x + y < x 因整型提升失效——QL 查 AddExpr 与关系运算共用操作数、操作数类型宽度小于 4 字节且无显式转换
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: semmle-ql-integral-promotion-overflow-check
tags:
- semmle
- ql
- codeql
- sast
- cpp
- integer-overflow
- integral-promotion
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
  verified_at: '2026-12-20T19:32:42+08:00'
  notes: 已对照原文核对：QL 查询代码与原文逐字一致（AddExpr/RelationalOperation/forall 宽度<4 字节/排除显式转换），整型提升使 x+y<x 失效的原理与原文一致；未运行 QL
url: /docs/code-analysis/static/sast/code-analysis-sast-semmle-ql-integral-promotion-overflow-check/
draft: false
kb_aliases:
- 整型提升 溢出检查
- x + y < x 溢出检查失效
- Semmle QL 变体分析
- QL AddExpr RelationalOperation
- Useless overflow check due to integral promotion
- 不正确的整数溢出检查
- variant analysis
---

## 一句话结论

C/C++ 里常把 `if (x + y < x)` 当作无符号加法溢出检查，但当 x、y 的类型宽度小于 int（如 `unsigned short`）时，C 的整型提升使表达式按 `(unsigned int)x + y < x` 计算、不会在 32 位处回绕，检查失效；用 Semmle QL（CodeQL 前身）写结构查询——匹配「加法表达式与关系运算共用同一操作数 v、关系运算另一操作数是该加法、加法的两个操作数类型宽度都小于 4 字节、且加法未被显式转换」——即可跨代码库找出该模式的所有变体（原始漏洞在 Chakra/Edge JS 引擎中报告，另在多个 Windows 组件里找到变体）。

## 原理

- **无效的溢出检查**：`if (x + y < x) { /* handle integer overflow */ }` 是检查无符号加法的常见惯用法（溢出则结果小于 x）。若 x、y 为 `unsigned short` 等窄类型，整型提升把它们提升到 `unsigned int` 再相加，16 位回绕不会发生，比较恒为假，溢出处理分支永不进入。
- **QL 查询（原文）**：

```ql
import cpp

from AddExpr a, Variable v, RelationalOperation r
where a.getAnOperand() = v.getAnAccess()
  and r.getAnOperand() = v.getAnAccess()
  and r.getAnOperand() = a
  and forall(Expr op | op = a.getAnOperand() | op.getType().getSize() < 4)
  and not a.getExplicitlyConverted().getType().getSize() < 4
select r, "Useless overflow check due to integral promotion"
```

- **逐条解读**：`AddExpr`/`Variable`/`RelationalOperation` 是快照数据库里表示加法表达式、变量、关系运算的 QL 类；`a.getAnOperand() = v.getAnAccess()` 与 `r.getAnOperand() = v.getAnAccess()` 要求加法与关系运算各有一个操作数是变量 v 的访问；`r.getAnOperand() = a` 要求关系运算另一操作数是该加法；`forall(Expr op | op = a.getAnOperand() | op.getType().getSize() < 4)` 要求加法两个操作数的类型都小于 4 字节（会被整型提升）；`not a.getExplicitlyConverted().getType().getSize() < 4` 排除显式转换（如 `(unsigned short)(x + y) < x` 不会被报）；`select` 输出命中的关系运算。
- **原文结果**：与 Chakra 中报告的原始漏洞匹配，Chakra 内没有其它变体；把查询用于其它 Windows 组件时发现了数个变体。
- **为什么用 QL**：这类「小模式」在大代码库里靠人工 grep 很难找全；把根因语义（共用操作数 + 类型宽度 + 无转换）写成查询后可跨代码库重跑（变体分析）。

## 触发条件

- 目标为 C/C++ 代码并有 Semmle QL / CodeQL 数据库（原文用 QL for Eclipse 时代的快照数据库）；
- 代码存在 `x + y < x` 型（无符号）加法溢出检查；
- 加法操作数类型宽度 < 4 字节（unsigned short / unsigned char 等）且加法结果未被显式转换为更宽类型。

## 利用步骤

1. 从已知漏洞做根因分析，抽象出模式：无符号窄类型加法溢出检查被整型提升绕过。
2. 按原文写 QL 查询（AddExpr + RelationalOperation 共用操作数、forall 操作数宽度 < 4、排除显式转换）。
3. 在目标代码库的 QL 快照上运行查询，得到跨组件变体列表。
4. 人工复核每个命中（是否无符号、比较方向、类型提升是否成立）。

## PoC

见上「原理」中的原文 QL 查询。原文在 Chakra 上只匹配到原始漏洞本身；对其它 Windows 组件运行后得到多个变体。

## 变体与关联

- 变体：`x - y > x`（减法溢出检查）、先 `t = x + y` 再 `if (t < x)`、`x + y < y` 等价写法，均可放宽/调整查询匹配；显式转宽（`(uint64_t)x + y < x`）是正确修复，查询的 `getExplicitlyConverted` 正是排除它。
- 关联卡：[[code-analysis-sast-codeql-cpp-refcount-imbalance-ifstmt-pattern]]、[[code-analysis-sast-codeql-cpp-array-oob-offset-sink-sanitizer]]、[[code-analysis-sast-codeql-bcopy-mbuf-data-guarded-size-predicate]]（同路径 CodeQL/QL 结构查询卡）。
- 边界：该查询纯结构匹配，不校验有无符号与数据流，需人工复核；整型提升规则依赖平台（`int` 至少 16 位，常见平台 32 位）。

## 检测与防御

- 修复：把操作数先转成更宽类型再比较（如 `if ((uint64_t)x + y < x)`），或改用安全库（SafeInt 等，注意 SafeInt 构造要先包操作数）；
- 检测：按上述 QL 模式做静态扫描；开启 `-Wtype-limits` 等编译告警。
