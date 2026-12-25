---
id: ctf-misc-math-multi-stage-z3-linear-prime-index-triple-integral
title: 多段数学题串 flag：z3 Real 解四元线性方程组 + 质数区间列表 index 差分取 primes[37]（0x1924dd7） + 三重积分与物理量求导求余下段
type: scenario
domain: ctf
path: ctf/misc
technique: math-puzzle-z3-linear-system-prime-index-calculus-chain
tags:
- ctf
- misc
- math
- z3
- linear-equations
- prime-index
- integral
- calculus
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1330
  verified_at: '2026-12-16T20:02:49+08:00'
  notes: 已对照原文多段数学题与截图核对：z3 Real 四元线性方程组系数与常数、primes.index(26366621)=111、primes.index(26366033)=74、111-74=37、primes[37]=26365399→hex 0x1924dd7、三重积分与物理 ΔV/Δt=80 手写卷面、最终 flag 前缀 01924dd7 等均与原文一致。无 sources/source_url，domain 与 path 首段一致，未含赛事/题目名；无版本声明。
url: /docs/ctf/misc/ctf-misc-math-multi-stage-z3-linear-prime-index-triple-integral/
draft: false
kb_aliases:
- z3 线性方程组
- primes.index 素数表索引
- primes.index 差分取素数
- 三重积分求体积
- 数学谜题拼 flag
- 高数微积分 CTF misc
- 联立线性方程 z3 Real
---

## 一句话结论

遇到把 flag 拆成多段、每段对应一道数学/物理计算题的 Misc 题时，按段各用对应工具即可：四元线性方程组交给 z3 的 `Real` 变量方程求解；某段用“26000000–26500000 范围内的质数列表”做 `primes.index(a)-primes.index(b)` 得到下标再取 `primes[idx]`，转 hex 得到 `0x1924dd7`（即 flag 片段 `01924dd7`）；其余段按卷面积分（三重积分/体积）与物理公式求导算出；最后按题目模板（如 `flag{...}`）拼接各段。

## 原理

- **z3 解线性方程组**：题目给 4 个未知数 `a1..a4` 的 4 条线性方程（系数与常数都是大整数）。用 `z3.Real` 声明变量、`Solver().add(...)` 添加四条等式，`check()`/`model()` 即得精确解（线性整数/有理数方程不需要爆破；若解为分数/取整，按题目要求处理）。
- **质数表索引差分定位**：Part 2 不是直接给素数，而是引用指定区间的质数列表（原文链接为 26000000–26500000 的素数列表）。对候选素数用 `list.index(x)` 取在列表中的序号，两序号相减得 37，再用 `primes[37]` 取到 26365399，`hex(26365399)` = `0x1924dd7` → 补零成 flag 的首段 `01924dd7`。这类题的索引通常以 0 或 1 起始，差值与取出的值要按 flag 段格式核对。
- **积分/物理量计算**：该部分可能是三重积分/定积分求体积（卷面积分式如 `∫dz∫dθ∫ r^? dr` 得 `1008/3 π` 等）与物理运动学/导数（如 `r=2-5t`、`S=πr²`、`ΔV/Δt=...=80`）等公式计算；按题目给出的表达式和数值代入求解，得到对应的数字/字母段。原文把手写计算拍照，需从图片读公式并复算核对。
- **拼接**：各段按题目提示的顺序/格式填入 `flag{...}`；原文最终结果为 `flag{01924dd7-1e14-48d0-9d80-fa6bed9c7a00}`（其中 01924dd7 来自质数索引段）。

## 触发条件

- CTF Misc/Crypto 中出现多段独立小计算（代数方程、质数索引、积分/物理公式等），每段输出 flag 的一段。
- 方程可被 z3/符号计算求出，或数值可直接算；质数列表可从题目附件/网页/生成器获得（区间已知）。
- 需要按题目格式拼接并校验（如 UUID 样式/总长固定）。

## 利用步骤

1. 读题把 flag 格式与各段提示拆开（常见是 UUID 样式分段）。
2. 方程段：把系数写成 `s.add(c1*a1 + c2*a2 + c3*a3 + c4*a4 == C)`（`Real` 变量），`s.check()` 后取 `model()` 输出各变量。
3. 质数段：生成/获取指定区间的质数列表 `primes`；按题目给的数求 `primes.index(x)`、`primes.index(y)`，以差值作为下标取 `primes[diff]`，转十六进制（去掉 `0x`、按段长补零）得 flag 段。
4. 积分/物理段：按题目卷面公式代入积分上限/下限计算（可用 sympy 或手算），物理量按导数/变化率代入数值；注意单位和取整。
5. 按提示拼接各段；若某段不匹配（大小写/补零），回查索引基号（0/1）、十六进制大小写与积分常数。

## PoC

z3 四元线性方程（原文结构）：

```python
from z3 import *
a1, a2, a3, a4 = Real("a1"), Real("a2"), Real("a3"), Real("a4")
s = Solver()
s.add(13627*a1 + 26183*a2 + 35897*a3 + 48119*a4 == 347561292)
s.add(23027*a1 + 38459*a2 + 40351*a3 + 19961*a4 == 361760202)
s.add(36013*a1 + 45589*a2 + 17029*a3 + 27823*a4 == 397301762)
s.add(43189*a1 + 12269*a2 + 21587*a3 + 33721*a4 == 350830412)
print(s.check(), s.model())
```

质数表索引差分（原文）：

```python
# 需要 26000000–26500000 区间的质数列表 primes（0 起始）
print(primes.index(26366621))   # 111
print(primes.index(26366033))   # 74
print(111 - 74)                 # 37
print(primes[37])               # 26365399
print(hex(26365399))            # '0x1924dd7' -> 段 '01924dd7'
```

积分/物理段（原文手写卷面示例，按题目原式复算）：

```text
三重积分/体积：∫ ... = 2π * [1/3 z^3]_?^8 = 1008/3 π   （按原文卷面公式与上下限）
运动学求导：  r = 2 - 5t, S = (2-5t)^2 π, ΔV/Δt = ... = 80
```

最终拼接：`flag{01924dd7-1e14-48d0-9d80-fa6bed9c7a00}`。

## 变体与关联

- 方程求解变体：sympy `solve`/`linsolve`、numpy 线性求解、模方程（改成 z3 Int/BitVec 或模运算）；z3 Real 对分数解可直接输出 Rational。
- 索引变体：质数列表也可换成 π 的小数位、斐波那契、月日/ASCII 表等“按 index 取值”的字典；差值取下标时注意 0/1 基。
- 积分/物理段变体：二重/三重积分、曲线积分、导数/变化率、单位换算；可用 sympy.integrate 验证手算。
- 关联：[[ctf-reverse-batch-funcn-linear-equations-idapython-z3]]、[[ctf-reverse-matrix-permutation-xor-conditional-breakpoint-z3]]、[[ctf-crypto-z3-short-input-128bit-state-constraint]]、[[ctf-misc-z3-mba-blast-int-overflow-simplifier-escape]]。
- 边界：z3 对非线性/超过实数理论可解性的方程可能 unknown；质数列表区间/起点若错位会取错素数，需要核对列表来源；积分常数/上下限写错会导致段值不对。

## 检测与防御

- 这是 CTF Misc 解题技巧记录，不涉及真实漏洞；出题/解题时注意不要将 flag 线索简单拼成可暴力位数（本题每段可独立计算）。
- 对训练/教学：把多学科公式题串联可训练“拆题-工具选择-复核”的流程；应提供足够明确的格式提示（段长、进制、0/1 基）以免歧义。
