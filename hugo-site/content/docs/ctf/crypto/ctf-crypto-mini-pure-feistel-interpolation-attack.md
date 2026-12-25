---
id: ctf-crypto-mini-pure-feistel-interpolation-attack
title: 6 轮 Pure Feistel（F-box=x³，GF(2^24)）插值攻击：猜末轮密钥 + 拉格朗日插值验次数，29 组 (X,C) 明文恢复轮密钥
type: scenario
domain: ctf
path: ctf/crypto
technique: pure-feistel-cube-fbox-interpolation-attack
tags:
- ctf
- crypto
- feistel
- interpolation-attack
- knudsen
- gf-2^24
- key-recovery
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1288
  verified_at: '2026-12-15T05:26:32+08:00'
  notes: 已对照原文正文与4张图核对：t=6、3^{t-3}+2=29 组、deg(h)=3^{t-3} 判定与插值步骤一致；PoC 未在原文贴出（仅公式），未本机复现。
url: /docs/ctf/crypto/ctf-crypto-mini-pure-feistel-interpolation-attack/
draft: false
kb_aliases:
- Pure Feistel 插值攻击
- Knudsen interpolation attack
- F-box x^3 插值
- 拉格朗日插值 次数检验
- GF(2^24) Feistel
- 末轮密钥猜测
---

## 一句话结论

Pure 是一种 F-box 为 `x³` 的 Feistel 网络（在 GF(2^24) 上、6 轮、密钥取自小写字母与数字）：由 Knudsen 的插值攻击（FSE 1997），t 轮后在把明文写成 `(X, C)`（C 固定常数）的常数左半时，输出形如 `(X^{3^{t-2}} ⊕ g_{t-2}(X), X^{3^{t-1}} ⊕ g_{t-1}(X))` 且 `deg(g_i) ≤ 3^i - 1`。于是取 `3^{t-3}+2` 个（t=6 时 29 个）`(X_i, C)` 明文、对密文 `(C_L^{(i)}, C_R^{(i)})` 猜最后一轮密钥 k* 算出 `D_i = C_L^{(i)} ⊕ (C_R^{(i)} ⊕ k*)^3`，用 (P_i, D_i) 做拉格朗日插值得到 h(X)，`deg(h) == 3^{t-3}`（27）时 k* 即末轮密钥；逐轮恢复后两轮密钥用 C 与 X 爆破。

## 原理

- **构造**：Pure 是 Feistel 网络，F-box = `x³`（次数很低）；轮数 t=6；运算在 GF(2^24) 上（`+` 为异或），key 取值限定在小写字母和数字（可枚举）。
- **多项式结构**：设明文 `(X, C)`，C 为常数：
  - 1 轮后：`(C, X ⊕ C*)`（C* 为另一常数）
  - 2 轮后：`(X ⊕ C*, X³ ⊕ g_1(X))`，`deg(g_1(X)) ≤ 3^1 - 1`
  - t 轮后：`(X^{3^{t-2}} ⊕ g_{t-2}(X), X^{3^{t-1}} ⊕ g_{t-1}(X))`，`deg(g_i(X)) ≤ 3^i - 1`
  - 只要 `3^{i-2} ≤ 2^24 - 1`，`l_i(X) = X^{3^{i-2}} ⊕ g_{i-2}(X)` 是多项式且 `deg(l_i(X)) ≤ 3^{i-2}`。
- **攻击步骤（原文 5 步）**：
  1. 随机选取 `3^{t-3}+2` 个明文 `P_i = (X_i, C)`，加密得密文 `C_i = (C_L^{(i)}, C_R^{(i)})`（t=6 → 29 组）。
  2. 随机挑最后一轮密钥 `k*`，计算 `D_i = C_L^{(i)} ⊕ (C_R^{(i)} ⊕ k*)^3`。
  3. 用 `(P_i, D_i)`（i=1..29）做拉格朗日插值求 h(X) 使 `h(P_i)=D_i`。
  4. 检验 `deg(h(X)) == 3^{t-3}`（27）。不成立 → k* 错，回步骤 2 重猜；成立 → k* 就是最后一轮 key。
  5. 同理恢复第 3..t 轮的密钥；剩余第 1、2 轮密钥用已知 C 和 X 爆破（key 字符集小写字母+数字）。
- **为什么成立**：x³ 的代数次数低，固定左半 C 后整个 t 轮加密关于右半 X 是可插值的低次多项式；错误的末轮密钥会让插值次数超高，于是“次数检验”成为一个判定 oracle。
- **备注**：原文承认服务器端 `recv(1024)` 写错制造了非预期解（数据接收错位）。

## 触发条件

- 目标为 Feistel 网络、轮数 t 已知且较小（本例 6）、F-box 为低次数单项式（x³）或等价低代数结构。
- 允许选择明文（可把明文构造成 (X, 常数 C) 形式）。
- 域大小足够（GF(2^24)）使 `3^{i-2} ≤ 2^24 - 1` 在可恢复的轮上成立。
- 密钥空间小（小写字母+数字）以便最后爆破前两轮。

## 利用步骤

1. 收集 `3^{t-3}+2` 个 `(X_i, C)` 对应的密文 `(C_L^{(i)}, C_R^{(i)})`（t=6 → 29）。
2. 枚举候选末轮密钥 k*（或随机试）：计算 `D_i = C_L^{(i)} ⊕ (C_R^{(i)} ⊕ k*)^3`。
3. 对 (X_i, D_i) 拉格朗日插值（在 GF(2^24) 上）得 h(X)，检查 deg(h)==3^{t-3}。
4. 次数命中即确定 k*；固定该轮后对更早轮重复相同手法恢复第 3..t 轮。
5. 剩余 1、2 轮密钥在 key 字符集内暴力/利用 C、X 求解。
6. 用恢复的完整密钥解密目标密文得 flag。

## PoC

无完整 PoC（原文公式与步骤见图片，exp 在仓库文件中未贴出）；关键计算式：`D_i = C_L^{(i)} ⊕ (C_R^{(i)} ⊕ k*)^3`、拉格朗日插值后 `deg(h) == 3^{t-3}` 判定。

## 变体与关联

- 同族插值攻击：[[ctf-crypto-obscured-twinpeaks-conjugate-7query-interpolation-attack]]（TwinPeaks 类 6 轮 Feistel，选择明文 + 共轭换元）。
- 其它 Feistel 低次攻击：[[ctf-crypto-arx-feistel-prf-mod17-invariant-distinguisher]]。
- 边界：轮数增加到 `3^{t-3} > 2^24` 或 F-box 换成高次/复合时插值失效；需改差分/线性/积分攻击。

## 检测与防御

- 密码学视角：低代数次数 S-box + 少轮数 Feistel 易被插值/积分攻击；应使用高次数非线性层与足够轮数。
- CTF 防御：轮数 ≥ 6 之外再加密钥白化/多 S 盒，限制选择明文数量。
