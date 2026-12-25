---
id: ctf-misc-z3-mba-blast-int-overflow-simplifier-escape
title: Z3 的 MBA-Blast tactic 系数类型不一致（long long 存储、int 计算）：用多个大系数 term 触发 basis_comb 整数溢出使简化结果错误
type: scenario
domain: ctf
path: ctf/misc
technique: z3-mba-blast-int-overflow-escape
tags:
- z3
- mba
- integer-overflow
- symbolic-execution
- ctf
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1067
  verified_at: '2026-12-11T16:11:07+08:00'
  notes: 已对照原文 Misc/mba 核对：MBA-Blast 作为 Z3 Tactic、coeff_type(long long) 与 construct_simplified_mba 的 basis_comb(int) 类型不一致、64-bit BV、Lark Parser 单整数≤8位、term≤15、需 basis 含±2 的 bool function、12 个 99999999*~(x^y) 表达式，均与原文一致；已将服务端判定措辞改为“简化过程出错（结果与原式不等价）”。
url: /docs/ctf/misc/ctf-misc-z3-mba-blast-int-overflow-simplifier-escape/
draft: false
kb_aliases:
- mba
- MBA-Blast 整数溢出
- Z3 tactic 漏洞
- 简化器绕过
- basis_comb 溢出
---

## 一句话结论

题目把基于 MBA-Blast 算法的 MBA（Mixed Boolean-Arithmetic）简化器实现为 Z3 的 Tactic，要求构造“使简化过程出错”的表达式换取 flag。读 `mba_tactic.cpp` 可见每项系数用 `coeff_type`（long long）存放，但 `construct_simplified_mba` 计算 `basis_comb` 时用了 `int`；`server.py` 中所有 BV 都是 64 位，简化过程在 int 上溢出。

## 原理

- **类型不一致**：MBA 表达式按 basis 展开时，`coeff_type`（long long）保存系数，而 `basis_comb` 以 `int` 累计——64 位 BV 的系数在 int 中截断/溢出。
- **触发条件**：Lark Parser 限制单个整数 ≤8 位（<10^8），所以必须用多个 term 各自的系数累加越过 int 边界；题目又限制 term 数 ≤15，因此必须选 basis vector 中含 2 或 -2 的 bool function（让少量项放大系数）。
- **构造**：如 `99999999*~(x^y)` 重复 12 次，每项系数 99999999 在 basis 展开后叠加，`basis_comb` 的 int 计算溢出，简化结果与原式不等价；提交该表达式（服务端以 Z3 证明“简化前后不同”）即得 flag。
- **意义**：利用符号执行/优化工具自身的实现缺陷（类型截断）制造“简化器逃逸”，属于工具链 bug 的攻防面。

## 触发条件

- 目标服务把 MBA-Blast 简化作为 Z3 Tactic 运行，且使用 64 位 BV、内部用 int 计算 basis 组合。
- 输入解析限制单整数位数与 term 数，但仍可用多项大系数叠加。
- 服务端以“简化结果错误/不等价”作为成功判定。

## 利用步骤

1. 读 `mba_tactic.cpp` 确认 `coeff_type` 与 `basis_comb` 类型宽度、BV 位宽（64）。
2. 选 basis 含 ±2 的 bool function（如 `~(x^y)`），使单 term 系数翻倍。
3. 构造 12 个 `99999999*~(x^y)` 之和（≤15 term），使 basis 组合在 int 上溢出。
4. 提交表达式；服务端判定简化过程出错（结果与原式不等价）→ 输出 flag。

## PoC

```text
99999999*~(x^y)+99999999*~(x^y)+99999999*~(x^y)+99999999*~(x^y)+99999999*~(x^y)+99999999*~(x^y)+99999999*~(x^y)+99999999*~(x^y)+99999999*~(x^y)+99999999*~(x^y)+99999999*~(x^y)+99999999*~(x^y)
```

## 变体与关联

- 变体：任何“分析/求解工具自身实现 bug”（类型截断、整数溢出、缓存复用错误）都可作为绕过手段；与符号执行器/简化器对抗同族。
- 关联：Z3 Tactic 定制与 BV 位宽交互；MBA 混淆本身的对抗（反向简化）。
- 边界：原文为 CTF（confidence medium）；溢出点与 term 数限制按题设实现。

## 检测与防御

- 工具实现：系数与中间累计统一使用与 BV 位宽匹配的类型（或 arbitrary precision）；对 basis 组合加范围检查。
- 服务化：对用户提交的表达式做独立等价性验证（多引擎交叉），不以单一简化器输出为准。
