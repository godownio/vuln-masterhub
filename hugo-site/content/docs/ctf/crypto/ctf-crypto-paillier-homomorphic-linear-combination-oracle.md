---
id: ctf-crypto-paillier-homomorphic-linear-combination-oracle
title: Paillier 同态密文运算构造验证值：c1·c2·c3·c4⁻¹ mod n² 让服务端解密出 (n1+n2)+(n3−n4)
type: scenario
domain: ctf
path: ctf/crypto
technique: paillier-homomorphic-linear-combination-oracle
tags:
- ctf
- crypto
- paillier
- homomorphic
- oracle
- mod-n2
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1047
  verified_at: '2026-12-10T17:20:35+08:00'
  notes: 已对照原文seal_the_deal题核对（本篇无图片）：题目用g=n+1的Paillier加密4个16bit数，res=(n0+n1)+(n2-n3)，接受pass_code并decrypt后比较；card的pass_code=c1*c2*c3*c4^-1 mod n^2与原文EXP product/inv_c4计算一致，60秒限时与pwntools交互描述一致，最终flag flag{...}一致；与既有ctf-crypto-paillier-gn1-recover-r-divide-n-decrypt为不同链（本卡不分解n而是同态+解密oracle）；无source泄漏，CTF题无受影响版本
url: /docs/ctf/crypto/ctf-crypto-paillier-homomorphic-linear-combination-oracle/
draft: false
kb_aliases:
- Paillier 同态加密
- 密文相乘对应明文相加
- pass_code 构造
- 同态解密 oracle
---

## 一句话结论

Paillier 的加法同态使"密文相乘 = 明文相加、密文求逆 = 明文取负"：服务端给出 `c1..c4 = Enc(n1..n4)`，并要求提交一个解密后等于 `(n1+n2)+(n3-n4)` 的数时，直接提交 `c1·c2·c3·c4⁻¹ mod n²` 即可，服务端解密得到的正是目标线性组合——无需分解 n、也不需要私钥。

## 原理

- **Paillier 同态性质**：`Enc(m1)·Enc(m2) mod n² = Enc(m1+m2)`；`Enc(m)⁻¹ mod n² = Enc(-m)`；`Enc(m)^k = Enc(k·m)`。因此密文空间里的乘/除/幂对应明文的线性组合。
- **服务端行为**：题目用 `g=n+1` 的 Paillier（标准简化形式）加密 4 个 16-bit 秘密并公开 `(n,g)` 与密文；随后接受任意整数 `pass_code`，调用 `decrypt(pass_code)` 并与 `res=(n1+n2)+(n3-n4)` 比较。等于把"对任意密文解密"的能力开放给了攻击者。
- **构造**：目标线性组合系数为 `+1,+1,+1,-1`，于是 `pass_code = c1*c2*c3*inv(c4) mod n²`；解密后 `m1+m2+m3-m4` 恰好等于 res。
- **为什么不需要私钥**：密文运算是公开可计算的（只要 n），解密由服务端代为执行；这不是攻破 Paillier 本身，而是协议把解密结果当验证、又把解密接口暴露给不可信输入导致的 oracle 滥用。
- **包络/时间限制**：交互题常加 60s 限时，用 pwntools 解析参数并即时计算提交即可。

## 触发条件

- 服务端使用 Paillier 等加法同态加密，公开公钥 `(n,g)` 与多个密文。
- 验证逻辑让客户端提交任意密文，服务端解密后与一个由秘密值线性组合成的目标比较（把解密当"开锁"接口）。
- 线性组合系数已知（题目代码可见），密文乘法/模逆可算。

## 利用步骤

1. 连接服务，解析 `(n,g)` 与 `c1..c4`。
2. 令 `n_sq = n*n`，按目标组合计算 `pass_code = (c1*c2 % n_sq) * c3 % n_sq * pow(c4, -1, n_sq) % n_sq`。
3. 将 `pass_code` 作为"passcode"提交，服务端解密得 `m1+m2+m3-m4` 与 res 相等，返回 flag。
4. 交互需在限时内完成，脚本一次跑完。

## PoC

```python
from pwn import *
import re

r = remote('target', 2003)
r.recvline()                                    # Welcome...
n, g = map(int, re.findall(r'\d+', r.recvline().decode()))  # (n,g)= (..., ...)
ciphers = [int(r.recvline().decode().split(' = ')[1]) for _ in range(4)]
c1, c2, c3, c4 = ciphers
n_sq = n * n
pass_code = c1 * c2 % n_sq
pass_code = pass_code * c3 % n_sq
pass_code = pass_code * pow(c4, -1, n_sq) % n_sq
r.sendline(str(pass_code).encode())
print(r.recvall())
# b'... The flag is: flag{...}'
```

## 变体与关联

- 任意线性组合：目标为 `Σ a_i·m_i` 时提交 `∏ c_i^{a_i} mod n²`（负指数用模逆）；若含常数项，再乘 `Enc(const)`。
- 与"恢复随机数 r"的区别：[[ctf-crypto-paillier-gn1-recover-r-divide-n-decrypt]] 是分解 n 后从 `g=n+1` 直接解密单个密文；本卡不对 n 做任何分解，利用的是同态运算 + 服务端解密 oracle 的协议缺陷。
- 若服务端把解密结果回显（而不只比较），同样的乘法可直接读出目标明文，属于"同态加密 + 解密预言机"的通用模式（RSA 的隐式同态亦有类似 oracle 滥用）。
- 边界：验证若在密文域内完成（如证明 π 或签名校验），或对提交密文做证明/白名单，该方法失效。

## 检测与防御

- 不要把"解密任意提交的密文"作为验证接口；验证应在可信侧完成（先解密比较，不接受外部密文输入），或使用零知识证明/签名让客户端证明其值而不泄露/不触发解密。
- 对同态方案的 API 设计做威胁建模：任何"对用户输入密文做运算并泄露结果"的接口都是同态代数利用面。
- 本题类防御仅在于协议设计；Paillier 算法本身未被攻破。
