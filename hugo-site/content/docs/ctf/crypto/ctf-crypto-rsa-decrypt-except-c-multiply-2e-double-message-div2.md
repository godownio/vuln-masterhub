---
id: ctf-crypto-rsa-decrypt-except-c-multiply-2e-double-message-div2
title: RSA 解密服务只禁解 c 本身：提交 c·2^e mod n 得 2m mod n，偶数 /2、奇数 (M+n)/2 还原 m
type: scenario
domain: ctf
path: ctf/crypto
technique: rsa-decrypt-except-c-multiply-2e-bypass
tags:
- ctf
- crypto
- rsa
- chosen-ciphertext
- multiplicative
- decrypt-oracle
- homomorphic
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1402
  verified_at: '2026-12-20T02:51:22+08:00'
  notes: 已对照原文与截图 img/02 核对：服务端脚本（C==c 则 Nonono~、M=pow(C,d,n)、message:0x%x、Give me right message、MM==m 校验、Master in math!）、C=c*pow(2,e,n)%n 与 m/2 还原思路均一致。
url: /docs/ctf/crypto/ctf-crypto-rsa-decrypt-except-c-multiply-2e-double-message-div2/
draft: false
kb_aliases:
- C != c 绕过
- c * pow(2,e,n) % n
- RSA 乘性选择密文
- 只允许解密其他密文
- 2m 除 2 还原明文
- RSA 一次解密 oracle 绕过
- 同态乘法 2m
---

## 一句话结论

服务端给一次“解密任意密文，但不许解密 `c` 本身”的机会（`C == c` 则拒绝并重来）：利用教科书 RSA 的乘性 `(c·2^e)^d ≡ 2m (mod n)`，提交 `C = c·pow(2, e, n) % n`，服务端返回的 `M` 就是 `2m mod n`——`M` 为偶数则 `m = M/2`，为奇数则 `m = (M+n)/2`（因 `0 < m < n`）。

## 原理

- 无填充（教科书）RSA 的解密是 `C^d mod n`。对任意整数 `k`，`(k^e·c)^d mod n ≡ k·c^d ≡ k·m (mod n)`（`c^d ≡ m`，`(k^e)^d ≡ k`）。
- 取 `k = 2`：`C = c·2^e mod n`。只要 `c` 不特殊，`C ≠ c`，绕过 `if C == c: continue` 的过滤。
- 服务端算 `M = C^d mod n = 2m mod n`。由于 `0 < m < n`：
  - 若 `2m < n`，则 `M = 2m`，直接 `m = M // 2`；
  - 否则 `M = 2m - n`（奇数，与 `n` 奇偶性相关），`m = (M + n) // 2`。
  原文脚本直接 `m/2`（该题 `2m < n` 恰好成立），一般化时应做奇偶修正。
- 本质是 RSA 的乘法同态：攻击者不需要分解 `n`，只要能把目标密文“乘性变换”后送进解密 oracle，再对结果做已知整数除法。
- 注意该攻法只对无填充 RSA 成立；若解密带 OAEP/PKCS#1 v1.5 填充校验，`2m mod n` 不再具有合法填充结构，乘性被破坏。

## 触发条件

- 服务端给出 `n, e, c`（`c = m^e mod n`），提供一次任意密文 `C` 的解密：`M = pow(C, d, n)` 并把 `M`（如 `message:0x%x`）直接回显；
- 唯一限制是 `C == c` 时拒绝（提示 `Nonono~` / 重新生成）；
- 解密结果之后还要回传 “right message” `MM == m` 通过校验——得到 `m` 后回填即可；
- 加密为无填充 RSA。

## 利用步骤

1. 解析服务端发来的 `n, e, c`。
2. 计算 `C = c * pow(2, e, n) % n`（确保 `C != c`）。
3. 把 `C` 发给服务端，读取返回的 `M = pow(C, d, n)`。
4. 还原明文：`m = M // 2 if M % 2 == 0 else (M + n) // 2`。
5. 把 `m` 作为 “right message” 回传，通过 `MM == m` 校验，服务端返回 `m`；或用 `long_to_bytes(m)` 作后续密钥/IV 解开密文。

## PoC

```python
# 服务端（截图还原）：
#   print_output("n=0x%x\ne=0x%x\nc=0x%x\n" % (n, e, c))
#   C = int(raw_input().strip())
#   if C == c: print_output("Nonono~"); continue
#   M = pow(C, d, n); print_output("message:0x%x" % M)
#   MM = int(raw_input().strip()); if not MM == m: exit(1)
C = c * pow(2, e, n) % n          # (2^e · c)^d ≡ 2m (mod n)，且 C != c
sendline(str(C))
M = int(re.search(r"message:0x([0-9a-f]+)", recv()).group(1), 16)
m = M // 2 if M % 2 == 0 else (M + n) // 2   # 原文该题直接 m = M // 2
sendline(str(m))                  # 通过 MM == m
```

## 变体与关联

- **变体**：`k` 可取任意小整数（`C = c·pow(k, e, n) % n` 得 `k·m mod n`，按 `k` 枚举 `m = (M + t·n) // k, t = 0..k-1` 还原）；对两枚密文可求 `(c1·c2)^d = m1·m2` 再除法；只泄露“解密结果长度/高位”的 oracle 同样可用乘 2 方式变成盲乘性 oracle。
- **关联**：[[crypto-rsa-lsb-parity-oracle]]（同一 `pow(2, e, n)` 乘性，但那里 oracle 只给 `m mod 2` 奇偶位、需二分）；[[crypto-rsa-bleichenbacher-pkcs1v15-padding-oracle]]（带填充时乘性 oracle 的另类利用）；[[crypto-rsa-manger-oaep-first-byte-oracle]]。
- 同题的上一关“伪造 `(n,d)` 通过 `pow(c,D,N)==m` 校验”见 [[ctf-crypto-rsa-fake-private-key-pow-check-n-equals-cd-minus-m]]。

## 检测与防御

- 使用带随机填充的 RSA-OAEP 等方案，禁止使用无填充教科书 RSA 做解密接口；填充校验会使乘性篡改失效。
- 服务端不要把 `pow(C, d, n)` 的明文整数直接回显给调用方；私钥解密仅用于带完整性与会话绑定的协议（如 TLS）。
- 若必须提供解密能力，应拒绝所有由 `c` 乘性/线性派生的密文（黑名单不可行），或干脆不暴露“解密任意密文”的接口；同时用一次性会话密钥而非长期固定私钥。
