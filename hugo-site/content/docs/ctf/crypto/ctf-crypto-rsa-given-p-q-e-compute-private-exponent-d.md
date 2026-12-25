---
id: ctf-crypto-rsa-given-p-q-e-compute-private-exponent-d
title: RSA 已知 p、q、e 求私钥 d：n=pq、φ=(p−1)(q−1)、d=e⁻¹ mod φ（RSA-Tool 2 填数点 Calc D，或 pow(e,-1,φ) 一行算）
type: scenario
domain: ctf
path: ctf/crypto
technique: rsa-given-pqe-compute-private-exponent-d
tags:
- ctf
- crypto
- rsa
- key-generation
- modular-inverse
- rsatool
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1429
  verified_at: '2026-12-20T14:57:56+08:00'
  notes: 已对照原文核对：p/q/e 数值与 RSA-Tool 2 操作（Number Base 10、E 框十六进制填 11）跟原文截图一致，pow(e,-1,phi) 复算 d 一致
url: /docs/ctf/crypto/ctf-crypto-rsa-given-p-q-e-compute-private-exponent-d/
draft: false
kb_aliases:
- 已知 p q e 求 d
- RSA 密钥生成 计算 d
- RSA-Tool 2
- RSA-Tool Calc D
- 公钥参数求私钥指数
---

## 一句话结论

题目直接给出两个素数 p、q 和公钥指数 e 时，做 RSA 密钥生成的算术即可：n = p·q，φ(n) = (p−1)(q−1)，私钥指数 d = e⁻¹ mod φ(n)（需 gcd(e, φ)=1）。图形工具 RSA-Tool 2 中在 P/Q 填入 p、q、在 E 框（十六进制）填入 e，点 Calc D 即得 d；或一行 Python `pow(e, -1, (p-1)*(q-1))`。示例 p=473398607161、q=4511491、e=17 → n=2135733555619387051、d=125631357777427553。

## 原理

- RSA 公私钥满足 e·d ≡ 1 (mod φ(n))，当 n 为两素数之积时 φ(n) = (p−1)(q−1)。
- p、q 已知时 n 与 φ(n) 都可直接算出，d 就是 e 在模 φ(n) 下的乘法逆元（扩展欧几里得算法）；只要 gcd(e, φ)=1 就唯一存在。
- 所以“已知 p、q、e 求 d”没有密码学难度，本质是密钥生成计算练习；真实 RSA 的安全性完全依赖 p、q 保密。
- RSA-Tool 2 的使用要点：Number Base 选题目给出的进制（示例为十进制，p、q 按十进制填）；Public Exponent (E) 字段标注 [HEX]，恒按十六进制填（17 填 `11`，65537 填 `10001`）；点 Calc D 得到 Private Exponent (D)；界面同时给出 Modulus (N) 可核对。

## 触发条件

- 题目直接给出 p、q（或 n 与 φ）和 e，要求求 d / 生成私钥 / 解密；
- e 与 φ(n) 互素；
- 数据十进制与十六进制混合时需注意工具的进制设置（E 框按十六进制）。

## 利用步骤

1. 确认进制：RSA-Tool 的 Number Base 选 p、q 的进制（示例 10）；E 框按十六进制填 e（17 → `11`）。
2. 在 1st Prime (P)、2nd Prime (Q) 分别填入 p、q。
3. 点 Calc D 读取 Private Exponent (D)；可同时核对 Modulus (N) = p·q。
4. 也可用 Python 一条命令替代：`pow(e, -1, (p-1)*(q-1))`（或 gmpy2.invert）。

## PoC

```python
p = 473398607161
q = 4511491
e = 17
n = p * q
phi = (p - 1) * (q - 1)
d = pow(e, -1, phi)          # Python 3.8+；旧版用 gmpy2.invert(e, phi)
print(n)                     # 2135733555619387051
print(d)                     # 125631357777427553
assert (e * d) % phi == 1
```

## 变体与关联

- 给 n、e 与密文 c 而不给 p、q：先分解 n（见 [[crypto-rsa-tiny-modulus-128bit-direct-factorization]]），再用本卡公式求 d。
- 求到 d 后还要解密：`pow(c, d, n)`，或把 (n, e, d) 导出为 PEM 后 `openssl rsautl -decrypt`（见 [[ctf-crypto-rsa-pem-small-modulus-yafu-rsatool-openssl-railfence]]）。
- 若 gcd(e, φ) ≠ 1：e 在模 φ 下不可逆，需按题目特殊约定处理（如改用 lcm 或题目另有条件）。

## 检测与防御

- 检测：CTF 中“给了 p、q 求 d”属于基础计算题；实际系统绝不能泄露 p/q/d 等私钥材料。
- 防御：RSA 使用 2048 位以上模数，私钥在 HSM/密钥库内生成与使用；代码与配置中不得出现 p、q、d。
