---
id: ctf-crypto-rsa-fake-private-key-pow-check-n-equals-cd-minus-m
title: RSA 私钥校验只验 pow(c,D,N)==m：任选 d 令 N=c^d-m 伪造过检，因 c^d mod N 恒等于 m
type: scenario
domain: ctf
path: ctf/crypto
technique: rsa-fake-private-key-n-equals-cd-minus-m
tags:
- ctf
- crypto
- rsa
- fake-key
- verification-bypass
- modular-arithmetic
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1402
  verified_at: '2026-12-20T02:51:25+08:00'
  notes: '已对照原文与截图 img/01 核对：服务端脚本（n:/d: 输入、if not pow(c, D, N) == m: exit(1)、Oh, how you know the private key!、return m）与 d=97、n=pow(c,d)-m 思路均一致。'
url: /docs/ctf/crypto/ctf-crypto-rsa-fake-private-key-pow-check-n-equals-cd-minus-m/
draft: false
kb_aliases:
- RSA 伪造私钥通过校验
- N = pow(c,d) - m
- pow(c,D,N) == m
- 自选 d 自构造模数 n
- RSA 私钥验证绕过
- fake (n,d) RSA
---

## 一句话结论

交互式 RSA 题目给出明文 `m` 与密文 `c`，要求提交“私钥” `(N, D)`，但服务端只判断 `pow(c, D, N) == m`：此时可信参数其实是攻击者自由选择的——任选一个小指数 `d`（如 97），令 `N = pow(c, d) - m`，就必有 `c^d mod N = m`，校验直接通过，服务端随后把 `m` 交回。

## 原理

- 标准 RSA 私钥合法性的校验应验证 `N = p*q`、`e*d ≡ 1 (mod φ(N))`（或 λ(N)）以及 `1 < d < φ(N)`，并且用服务端自己的真实模数核对。只比对 `pow(c, D, N) == m` 的等式时，`(N, D)` 变成两个自由变量，条件极易满足。
- 取任意 `d ≥ 2`，令 `N = c^d - m`。只要 `c^d > 2m`（题目里 `c` 是数十到数百位的模幂结果，显然满足），就有 `0 < m < N` 且 `c^d = N + m`，于是 `c^d mod N = m`，即 `pow(c, d, N) == m` 恒成立。
- 另一视角：任何满足 `N | (c^d - m)` 且 `N > m` 的因子都可行，`N = c^d - m` 只是最简单的取法（无需分解）。
- 这是“等式型”校验题的通用缺陷：验证式里的量全部来自攻击者输入，没有任何量被服务端固定或绑定。原文脚本只是 `d = 97` 加 `n = pow(c, d) - m` 两行。

## 触发条件

- 服务端先输出明文整数 `m` 与对应密文 `c`（`c = m^e mod n`，十六进制），再要求输入 `n` 和 `d`；
- 校验逻辑形如 `if not pow(c, D, N) == m: exit(1)`，不检查 `N` 是否等于自己的模数，也不检查 `d` 与 `e` 的逆元关系；
- 攻击者可用大整数库计算 `c^d - m`（`d` 取小值即可）。

## 利用步骤

1. 从服务端首轮输出解析 `m` 与 `c`（十六进制转整数）。
2. 任选小指数 `d`（原文取 `97`），计算 `N = pow(c, d) - m`。
3. 按服务端提问顺序提交 `n`、`d`（原文先发 `n`、再发 `d`）。
4. 服务端计算 `pow(c, d, N) == m` 成立，输出类似 “Oh, how you know the private key!” 并返回 `m`。
5. 用拿回的 `m` 继续后续协议（原文用其十六进制字节串作 AES 的 IV/密钥解 flag）。

## PoC

```python
# 服务端校验逻辑（截图还原）：
#   print_output("n:"); N = int(raw_input().strip())
#   print_output("d:"); D = int(raw_input().strip())
#   if not pow(c, D, N) == m: exit(1)
d = 97
N = pow(c, d) - m          # 只需 c^d > 2m，即恒有 pow(c, d, N) == m
sendline(str(N))
sendline(str(d))
# 校验通过: assert pow(c, d, N) == m
```

## 变体与关联

- **变体**：`d` 可取 2、3 等更小值（`N = c^d - m` 同样成立）；也可取 `N` 为 `c^d - m` 的大于 `m` 的任意因子；若服务端还要求 `d > 1` 且为奇数等，换个 `d` 即可。
- **关联**：[[ctf-crypto-rsa-decrypt-except-c-multiply-2e-double-message-div2]]（同一交互题的下一关：只禁用 `c` 本身的解密 oracle 绕过）；[[crypto-rsa-lsb-parity-oracle]]（同为攻击者可选密文/公参的 RSA 交互缺陷）。

## 检测与防御

- **出题/靶场**：不要只验一个等式。应先确认 `N == n`（与服务端保存的真实模数比对），再验证 `pow(D, e, N) == 1` 且 `1 < D < φ(N)`，或干脆不接受外部 `(N, D)`。
- **真实系统**：RSA 密钥合法性检查必须验证 `N = p*q` 的素数结构、`e·d ≡ 1 mod λ(N)`、位长，以及 `m^e mod N == c` 的往返一致性；身份认证的“证明持有私钥”用途应使用签名挑战—应答（如 RSA-PSS/FIDO），而不是让对端提交 `(N, d)` 后由服务端代算 `pow(c, D, N)`。
