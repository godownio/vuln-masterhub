---
id: ctf-crypto-shifted-suffix-mod10n-crt-recover-plaintext
title: 大整数左移 k 位后的十进制低位还原：分解 10^n=2^n·5^n，消去 2 幂后在 5^n 下求逆恢复明文
type: scenario
domain: ctf
path: ctf/crypto
technique: shifted-integer-decimal-suffix-mod-10n-crt-recover
tags:
- ctf-crypto
- modular-arithmetic
- crt
- big-integer
- suffix
- rsa-adjacent
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1041
  verified_at: '2026-12-10T13:06:01+08:00'
  notes: 原文无图片，已对照原文 beginner 题面与 exp 核对：M*2^10000 = K mod 10^125、分解 2^125 与 5^125、验证 K 可被 2^125 整除、在 5^125 下求 2^9875 逆元；已把原文 flag 长度修正为 36 字节 288bit 仍小于 5^125
url: /docs/ctf/crypto/ctf-crypto-shifted-suffix-mod10n-crt-recover-plaintext/
draft: false
kb_aliases:
- M<<10000 endswith 125位
- 10^125 = 2^125 * 5^125
- 左移后十进制后缀
- 大整数低位恢复
- 模 5^125 求逆
---

## 一句话结论

题目给出 `M << k`（即 `M·2^k`）的十进制末 n 位 `K = (M·2^k) mod 10^n` 时，把模数分解为 `10^n = 2^n·5^n`：先验证 `K` 能被 `2^n` 整除，两边同除 `2^n` 得 `M·2^{k-n} ≡ K/2^n (mod 5^n)`，再乘 `2^{k-n}` 在模 `5^n` 下的逆元即得 `M mod 5^n`；若明文 `M < 5^n`，该余数就是 `M` 本身，转字节即恢复明文。

## 原理

- **把"后缀匹配"写成同余式**：`str(M << k).endswith(K_str)` 等价于 `M·2^k ≡ K (mod 10^n)`，其中 `n` 是给定十进制串的位数。
- **模数分解产生两段约束**：`10^n = 2^n·5^n`，且 `gcd(2^n, 5^n)=1`。等式成立首先要求 `2^n | M·2^k`；由于 `k ≥ n` 时 `M·2^k` 天然含 `2^n`（不要求 `M` 为偶），所以 `K` 必须能被 `2^n` 整除，否则无解——这一步同时用于校验输入数据是否完整/未被截断。
- **消去 2 幂**：两边同除 `2^n` 得 `M·2^{k-n} ≡ K/2^n (mod 5^n)`。注意这里是在整数意义下先验证整除再除，等价于模 `5^n` 的线性同余。
- **求逆得余数**：`gcd(2^{k-n}, 5^n)=1`，逆元存在，`M ≡ (K/2^n)·(2^{k-n})^{-1} (mod 5^n)`。原文 `k=10000, n=125`，即 `2^{9875}` 在模 `5^125` 下的逆。
- **何时余数就是明文**：`5^125 ≈ 2^290`，而 flag 长度 ≤ 50 字节（≤400 bit）时不一定成立；原文 flag 为 36 字节（288 bit）< 290 bit，所以解出的余数直接就是 `M`。若 `M ≥ 5^n`，需要枚举 `M = a + t·5^n` 并用长度/已知前缀/字符集筛选，或结合 `2^n` 侧做 CRT 后再用范围限定。
- **CRT 视角**：完整解满足 `M ≡ 0 (mod 2^n)` 与 `M ≡ a (mod 5^n)`（这里 `a` 是上式余数），CRT 给出模 `10^n` 的唯一解；当 `M < 5^n` 时 `M=a`。

## 触发条件

- 已知形如"某大整数左移 k 位后的十进制末 n 位"或"`M·2^k mod 10^n`"的等式。
- 移位数 `k ≥ n`（保证 2 幂约束可直接消去；`k < n` 时需保留 `2^{n-k}` 因子分情况处理）。
- 明文规模满足 `M < 5^n`，或可借助长度/前缀约束在 `M = a + t·5^n` 的候选中筛选。
- `K` 必须能被 `2^n` 整除（数据一致性的必要条件）。

## 利用步骤

1. 从题面提取 `K` 的十进制串与移位数 `k`，确定 `n`（串长）。
2. 校验 `K % 2^n == 0`；不整除说明数据有误或需检查是否还有其他约束。
3. 计算 `K' = K // 2^n`、`mod5 = 5^n`、`inv = pow(pow(2, k-n, mod5), -1, mod5)`。
4. `a = K' * inv % mod5`，`long_to_bytes(a)` 得到候选明文。
5. 回验：`M * 2^k % 10^n == K`；若 `a` 不是完整明文，按 `a + t*5^n` 枚举（`t` 由明文最大长度限定）并按格式/字符集筛选。
6. 若 `k < n`，先按 2 的幂次分类：`M` 的 2 因子次数决定 `M·2^k` 的 2 进指数，逐一枚举 `v2(M)` 再用模 `5^n` 求逆。

## PoC

```python
import libnum

K = int('16732186163543403522711798960598469149029861032300263763941636254755451456334507142958574415880945599253440468447483752611840')
k, n = 10000, 125
assert n == len(str(K))

assert K % (1 << n) == 0          # 数据一致性：K 必须含 2^n 因子
Kp = K >> n                        # K // 2^n
mod5 = 5 ** n
inv = pow(pow(2, k - n, mod5), -1, mod5)
M = Kp * inv % mod5

print(libnum.n2s(M))               # b'flag{...}'
assert (M << k) % (10 ** n) == K   # 回验
```

说明：原文 `k=10000, n=125`，flag 36 字节 < `5^125`，故余数即明文；代码为原文 exp 的等价改写。未在本机复跑原题。

## 变体与关联

- 变体：`M·a ≡ K (mod 10^n)`（乘任意已知 `a`）时同法：分解 2/5 两段、分别消去/求逆。
- 变体：`M ≥ 5^n` 时枚举 `t` 并用已知 flag 前缀、长度、可打印字符集过滤；与 RSA 已知前缀/后缀类卡片的"候选择优"思路一致。
- 关联：[[crypto-rsa-m-greater-than-n-known-prefix-quotient-enumeration]]（明文大于模数时枚举倍数并用前缀限定）、[[crypto-prng-lcg-known-modulus-xor-keystream]]（同属"已知模数下的线性同余恢复"）。
- 边界：`K` 位数不足、`k < n`、或明文恰好 ≥ `5^n` 且无其他约束时，需要额外信息才能唯一定位。

## 检测与防御

- 本卡为 CTF/数学题技法，不涉及线上漏洞；工程侧的对应教训是：不要用"截断/移位后的十进制低位"作为隐藏信息的唯一保护，移位与十进制表示都是可逆的，必须依赖真正的密码学原语（如带密钥的加密/AEAD）。
- 若在协议中看到"只校验后缀/前缀"的完整性设计，应视为可构造性校验而非安全认证。
