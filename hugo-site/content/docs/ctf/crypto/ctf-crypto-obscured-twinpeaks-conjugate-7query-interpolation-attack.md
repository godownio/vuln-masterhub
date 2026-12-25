---
id: ctf-crypto-obscured-twinpeaks-conjugate-7query-interpolation-attack
title: 类双峰（TwinPeaks）6 轮 Feistel 变体的选择明文插值攻击：f/finv 共轭换元 + S(ay2)=ay3⊕ax1 构造 S 值 oracle，7 次加密还原 secret
type: scenario
domain: ctf
path: ctf/crypto
technique: twinpeaks-feistel-conjugate-chosen-plaintext-interpolation
tags:
- ctf
- crypto
- feistel
- interpolation-attack
- chosen-plaintext
- conjugation
- xor
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1288
  verified_at: '2026-12-15T05:26:47+08:00'
  notes: 已对照原文图01/02核对：F/G/f/finv 公式、6 轮 G 关系式与 7 次查询还原步骤一致；PoC 未贴出，未本机复现。
url: /docs/ctf/crypto/ctf-crypto-obscured-twinpeaks-conjugate-7query-interpolation-attack/
draft: false
kb_aliases:
- TwinPeaks 插值攻击
- NSUCRYPTO TwinPeaks
- 共轭换元 f/finv
- 选择明文插值
- S 值 oracle
- XOR Feistel 插值
---

## 一句话结论

一种基于 TwinPeaks 的 6 轮 Feistel 变体：`F(a,b,c,d) = (a+b+S(a+c), a+b+d+S(a+c), a+c+d, c+d+S(a+c))`，其中 `+` 均为异或、S 是未知 S 盒；它通过线性变换 f/finv 与 `G(a,b,c,d)=(b+S(a), c, d, a)` 共轭（F = f∘G∘finv）。对 6 轮 G 写出输出分量关系后，攻击者把输入先经 finv、输出再经 f（即把 F 当 G 来问），先用一次随机查询得到关系 `S(ay2)=ay3⊕ax1`，再用该关系构造任意 `S(X)` 的 oracle，逐段还原 secret 四个分量（原文称全部仅用 7 次加密机会）。

## 原理

- **定义（`+`=xor）**：
  - `F(a,b,c,d) = (a+b+S(a+c), a+b+d+S(a+c), a+c+d, c+d+S(a+c))`
  - `G(a,b,c,d) = (b+S(a), c, d, a)`
  - `f(a,b,c,d) = (a+c, b+c+d, b+d, a+b+c)`；`finv(a,b,c,d) = (a+b+c, a+d, b+c, a+c+d)`
- **共轭关系**：若 F 把 (a,b,c,d) 加密为 (a',b',c',d')，则 G 把 f(a,b,c,d) 加密为 f(a',b',c',d')；所以对 F 的选择明文查询要“输入过 finv、输出过 f”才等价于问 G。
- **6 轮 G 的输入输出关系**：设输入 (x1,x2,x3,x4)、输出 (y1,y2,y3,y4)：
  1. `y1 = x3 ⊕ S(x2 ⊕ S(x1)) ⊕ S(y4)`
  2. `y2 = x4 ⊕ S(x3 ⊕ S(x2 ⊕ S(x1)))`
  3. `y3 = x1 ⊕ S(y2)`
  4. `y4 = x2 ⊕ S(x1) ⊕ S(y3)`
- **S 值 oracle 的构造**：随机选 (ax1..ax4) 一次查询得 (ay1..ay4)，其中 `S(ay2) = ay3 ⊕ ax1`。由此可把输入构造成 `(ay2, ay2⊕ax1⊕ay3, ax1⊕ay3⊕sy2, sy3)` 一类形状，使输出 y2 正好等于 `sy3 ⊕ S(题目指定的 X)`，从而任意 `S(X) = y2 ⊕ sy3` 可求（每次查询得一个 S 值）。
- **逐段还原 secret**：
  - 假设 secret=(sx1,sx2,sx3,sx4)，要得到的是 enc_secret=(sy1,sy2,sy3,sy4)。
  - 构造输入得到 `sx1 = y2 ⊕ sy3`（把上式的 X 定成 sy2/相关项）。
  - 查询 `S(sx1)`、`S(sy3)` → `sx2 = sy4 ⊕ S(sx1) ⊕ S(sy3)`。
  - 查询 `S(sx2⊕S(sx1))`、`S(sy4)` → `sx3 = sy1 ⊕ S(sx2⊕S(sx1)) ⊕ S(sy4)`。
  - 查询 `S(sx3⊕S(sx2⊕S(sx1)))` → `sx4 = sy2 ⊕ S(sx3⊕S(sx2⊕S(sx1)))`。
  - 集齐 secret 后提交给服务器换 flag。
- **为什么成立**：F 是 G 的线性共轭，攻击者因此能对“6 轮简单 Feistel”做选择明文分析；S 盒未知但可通过一次查询泄漏的关系反复构造 oracle。

## 触发条件

- 目标为 6 轮 TwinPeaks 类 XOR-Feistel，S 盒未知但你被允许做有限次（原文 7~20 次）选择明文加密。
- 能自行做 finv 输入变换与 f 输出变换（公式已知）。
- 组内运算在 GF(2)^n（异或）上，且能对 secret 提交验证。

## 利用步骤

1. 按题目给的定义写出 `f/finv`；所有查询：`F(finv(input))` 的输出再过 `f` 即得 `G(input)`。
2. 随机选输入求一次输出，取关系 `S(ay2) = ay3 ⊕ ax1`。
3. 用已知关系构造 `(ay2, ay2⊕ax1⊕ay3, ax1⊕ay3⊕X, sy3)` 等输入，建立 `S(X) = y2 ⊕ sy3` 的 oracle。
4. 依 6 轮 G 的关系式，依次用 1+1+2+2+2 次查询求出 sx1→sx4（或按原文顺序）。
5. 提交 secret → flag。

## PoC

无完整 PoC（原文 exp 在仓库文件中未贴出，正文只给关系式与步骤）；核心关系式见上。

## 变体与关联

- 同思想的插值攻击：[[ctf-crypto-mini-pure-feistel-interpolation-attack]]（6 轮 Pure Feistel，F-box=x³，GF(2^24)，拉格朗日插值猜末轮密钥）。
- 其它 Feistel/ARX 区分与密钥恢复：[[ctf-crypto-arx-feistel-prf-mod17-invariant-distinguisher]]。
- 边界：轮数增加/非线性层变复杂后 6 轮关系式不再成立，插值攻击失效；查询次数受限时要复用同一 S 值。

## 检测与防御

- 密码学视角：低轮数 + 低代数次数的 Feistel（S 盒未知但结构公开）易受插值/选择明文攻击；应增加轮数并混入密钥白化/多 S 盒。
- CTF 防御：限制查询次数、隐藏精确结构细节或引入随机化。
