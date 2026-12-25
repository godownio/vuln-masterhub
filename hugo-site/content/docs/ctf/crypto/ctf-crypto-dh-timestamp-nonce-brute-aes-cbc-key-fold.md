---
id: ctf-crypto-dh-timestamp-nonce-brute-aes-cbc-key-fold
title: DH 随机数取自时间戳：从流量取服务器时间附近递减爆破 n1 == pow(base, i*0xdeadbeef, p)，共享密钥按 256 位分块循环 XOR 折叠成 AES-CBC 密钥
type: scenario
domain: ctf
path: ctf/crypto
technique: dh-timestamp-nonce-brute-aes-cbc-key-fold
tags:
- crypto
- diffie-hellman
- nonce
- timestamp
- weak-rng
- brute-force
- aes-cbc
- key-fold
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1396
  verified_at: '2026-12-19T22:47:23+08:00'
  notes: 已对照原文脚本核对时间戳爆破、256 位折叠 XOR 与 AES-CBC 解密；原文未给受影响版本
url: /docs/ctf/crypto/ctf-crypto-dh-timestamp-nonce-brute-aes-cbc-key-fold/
draft: false
kb_aliases:
- DH 时间戳随机数
- 弱随机数 Diffie-Hellman
- 时间戳爆破共享密钥
- 256 位折叠 XOR AES 密钥
- 前向保密失效时间种子
- 时间种子 DH 私钥
---

## 一句话结论

DH 的私钥指数不是真随机，而是 `时间戳 i × 常数`（原文 `i * 0xdeadbeef`）：公开值 `n1 = pow(base, i*0xdeadbeef, module)` 可截获，服务器近似当前时间可从 HTTP 流量（Date 头/请求时间）得到，从该时间起逐秒递减重算 `pow(base, i*0xdeadbeef, module)` 直到等于 n1 即得 i 与 nonce；随后 `key = pow(n2, nonce, module)` 按 256 位分块循环 XOR 折叠并转十六进制字节得 AES-CBC 密钥（IV 为 16 个字符 `'0'`），base64 解码密文即可解出明文。

## 原理

- **DH 流程**：双方各发 `pow(base, x, module)`（原文 `base=65537`、大素数 `module`）；攻击者截获 `n1`、`n2` 与密文。若 `x` 是真随机，由 `n1` 求 `x` 是离散对数难题，前向保密成立。
- **弱 RNG**：题目用当前 Unix 时间戳 `i` 乘常数 `0xdeadbeef` 作为私钥指数。时间只有秒级熵，且流量中带 HTTP 请求/响应时间（可粗估服务器时间），所以在估计值附近穷举 `i`：对每个候选算 `pow(base, i*0xdeadbeef, module)` 与 `n1` 比较，命中即恢复 `nonce = i*0xdeadbeef`。
- **共享密钥**：`key = pow(n2, nonce, module)`（等价于对方算的 `pow(n1, x)`），是大整数。
- **折叠成 AES 密钥**：把十进制 `key` 按 256 位分块循环 XOR——`aes_key ^= key & (2**256-1); key >>= 256`——得到不超过 256 位的整数（32 字节，AES-256）；`'%x' % aes_key` 转十六进制字符串（长度奇数时前补 `'0'`）再 `decode('hex')` 成 32 字节密钥。
- **解密**：密文 base64 解码，`AES.new(aes_key, AES.MODE_CBC, '0'*16).decrypt()` 后按 PKCS#7 `msg[:-ord(msg[-1])]` 去填充。
- **为什么成立**：私钥指数可由时间戳完全重算，等于把 DH 的指数熵压到秒级的几十万个候选；有了对方公钥值即可算共享密钥。
- **边界**：需知道服务器时间的近似值（误差越大穷举轮数越多；原文从 1537005600 起递减）；常数 `0xdeadbeef` 与折叠方式需从协议/题目实现得知。

## 触发条件

- 自定义 DH 协议，`base`、`module`、`n1`、`n2`、密文均可见；
- 私钥指数由时间戳（或秒级弱随机）乘常数派生；
- 能获得服务器近似当前时间（HTTP Date 头、响应时间、请求发起时刻）；
- 密文为 base64 + AES-CBC。

## 利用步骤

1. 抓流量取 `n1`、`n2`、`module`、`base` 与 base64 密文，记录 HTTP Date 等给出的服务器时间。
2. `i` 从该时间起逐秒递减，循环验证 `n1 == pow(base, i*0xdeadbeef, module)`，命中打印 i。
3. 计算 `nonce = i*0xdeadbeef`、`key = pow(n2, nonce, module)`。
4. 把 key 按 256 位分块 XOR 折叠并转 32 字节，IV 用 `b'0'*16`，base64 解码密文后 AES-CBC 解密并去填充。

## PoC

```python
from Crypto.Cipher import AES
import base64

n1, n2, module, base = ..., ..., ..., 65537   # 从流量中取出
enc = "..."                                    # base64 密文

i = 1537005600        # 服务器时间附近（HTTP Date/请求时间）
while True:
    i -= 1
    if n1 == pow(base, i * 0xdeadbeef, module):
        break

key = pow(n2, i * 0xdeadbeef, module)
aes_key, k = 0, key
while k > 0:                                  # 256 位分块循环 XOR 折叠
    aes_key ^= k & (2**256 - 1)
    k >>= 256
raw = '%x' % aes_key
raw = ('0' + raw) if len(raw) % 2 else raw
aes = AES.new(bytes.fromhex(raw), AES.MODE_CBC, b'0' * 16)
pt = aes.decrypt(base64.b64decode(enc))
print(pt[:-pt[-1]])
```

## 变体与关联

- 同族时间种子预测：[[ctf-crypto-xalan-math-random-time-seed-predict]]。
- 相关 nonce 泄露/复用：[[ctf-crypto-dsa-known-nonce-offset-two-signatures-key-recovery]]、[[ctf-crypto-dsa-deterministic-public-nonce-function-key-recovery-forgery]]。
- 变体：i 向前/向后两个方向枚举、时间戳为毫秒、常数不同；密钥派生不是 XOR 折叠而是截断/哈希（此时需按实现重算）；DH 换成 ECDH 但签名 nonce 相同弱点。

## 检测与防御

- 修复：私钥指数用 CSPRNG（`secrets.randbelow` / `os.urandom`）生成，不用时间戳；不引入自定义 DH，改用标准库实现（如 `cryptography` 的 DH）并校验参数。
- 审计：搜索 `int(time.time())` 参与 `pow`/密钥派生的代码；检查常数乘法形式的 nonce 生成。
- 检测：对短时间内重复/可预测的 DH 公钥值做异常告警。
