---
id: crypto-aes-ecb-block-splice-admin-cookie-forgery
title: AES-ECB 分块独立拼接：两次注册截取末块作为 auth cookie 伪造 admin 登录
type: scenario
domain: crypto
path: crypto/aes
technique: aes-ecb-block-splice-admin-cookie-forgery
tags:
- aes
- ecb
- block-cipher
- token-forgery
- auth-bypass
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-09'
updated: '2026-12-09'
verification:
  verified_by: verifier-V1014
  verified_at: '2026-12-09T23:08:18+08:00'
  notes: 已对照原文PoC核对：两次注册payload（33字节0x0f*16+0x0f+0x0f 与 0x0f*48+admin）、截取d[len(c):]作为cookie登录提交均与原文代码一致；0x0f填充与PKCS#7 15字节填充值相同，使首注册3个明文块与次注册前3块一致，原理成立。原文未展示服务端源码与flag回显，PoC未经实测（CTF WP给出即用脚本）。path合法、无sources、dedup无同链重复。
url: /docs/crypto/aes/crypto-aes-ecb-block-splice-admin-cookie-forgery/
draft: false
kb_aliases:
- ECB 伪造块
- ECB cut-and-paste
- auth cookie 块拼接
- 注册截块伪造 admin
- 块对齐 0x0f
---

## 一句话结论

当服务端把用户名（或类似明文身份串）直接 AES-ECB 加密后作为 auth cookie 返回，并且解密后信任其中的用户名时，可利用 ECB「相同明文块→相同密文块、块间完全独立」的特性：先注册一个在块边界前全是填充字符的用户名拿到 cookie `c`，再注册一个更长、末块恰为 `admin` 前缀的用户名拿到 cookie `d`；由于两个明文前部相同，`d` 的公共前缀（密文块）与 `c` 相同，截取 `d` 在 `len(c)` 之后的最后一块作为 cookie 提交，服务端解密该块得到以 `admin` 开头的明文，从而以 admin 身份登录。

## 原理

- **ECB 的分块独立**：AES-ECB 把明文按 16 字节分块、每块用同一密钥独立加密，无 IV/链式依赖；两块相同明文产生相同密文块，且任意块的密文可与其它密文块拼接/裁剪后单独解密。
- **块对齐构造**：先注册用户名 `\x0f * 16 + \x0f * 16 + \x0f`（33 字节，3 个块，末块为 1 个 0x0f + padding），服务端返回 cookie `c`（其明文前缀由服务端模板如 `user=` + 用户名构成，只要两次模板前缀一致）。
- **admin 块生成**：再注册用户名 `\x0f*48 + b"admin"`（53 字节，4 个块，前 3 块与第一次的填充区完全一致，第 4 块明文以 `admin` 开头）。服务端返回 cookie `d`；由于 ECB 的块独立性，`d` 的前 3 个密文块与 `c` 的对应块相同，第 4 块就是「admin 块」的密文。
- **截块伪造**：`target = d[len(c):]`（十六进制字符串按字符截取，等价于去掉公共前缀后取多出来的最后一块密文）；把它作为 auth cookie 提交，服务端单块解密得到 `admin` 开头的明文并通过身份校验，即完成伪造。
- **为什么成立**：服务端只做「解密→取用户名→信任」，不校验 token 的块数、整体结构或 MAC；ECB 又允许密文块任意拆分。即使有 PKCS#7 填充，单块解密后按填充剥除，`admin` 前缀仍然有效。
- **与 CBC 的区别**：CBC 链式依赖前一块，裁剪/拼接不会得到独立可控的明文块（除非操纵 IV 做比特翻转）；这正是 ECB 不宜用于认证数据的经典原因。

## 触发条件

- 目标使用 AES-ECB 加密用户名/身份信息并作为登录凭据（cookie/token），服务端解密后直接信任。
- 加解密使用固定密钥、无 MAC/签名、无块数与整体完整性校验。
- 攻击者可自由注册（决定明文内容与长度），并能观察返回的密文 cookie。
- 服务端明文模板前缀在两次注册中一致（通常是固定的 `user=`/`username=` 之类前缀）。

## 利用步骤

1. 注册用户名 `\x0f*16 + \x0f*16 + \x0f`，抓取服务端返回的 auth cookie `c`（十六进制/base64 视服务端而定）。
2. 注册用户名 `\x0f*16*3 + b"admin"`，抓取返回的 cookie `d`；确认 `d` 以 `c` 为公共前缀（前缀一致说明对齐正确）。
3. 取 `target = d[len(c):]`（去掉公共前缀后的最后一块密文）。
4. 选择「登录」并提交 `target` 作为 auth cookie，服务端解密得到 admin 身份，返回 flag/管理员权限。
5. 若模板前缀长度不同导致块偏移，可调整填充字节数（0x0f）使其与块边界对齐后重复上述步骤。

## PoC

```python
from pwn import *

io = remote('<host>', <port>)

# 1) 第一次注册：块对齐填充，拿到 cookie c
io.sendlineafter(b": ", b"1")
io.sendlineafter(b": ", b"\x0f"*16 + b"\x0f"*16 + b"\x0f")
io.sendlineafter(b": ", b"123")
c = io.recvline().decode().strip().split(": ")[-1]
print(f"First cookie: {c}")

# 2) 第二次注册：末块明文为 admin，拿到 cookie d
io.sendlineafter(b": ", b"1")
payload = b"\x0f"*16 + b"\x0f"*16 + b"\x0f"*16 + b"admin"
io.sendlineafter(b": ", payload)
io.sendlineafter(b": ", b"123")
d = io.recvline().decode().strip().split(": ")[-1]
target_cookie = d[len(c):].encode()   # 截取公共前缀之后的多余块（admin 块）

# 3) 用拼接块登录
io.sendlineafter(b": ", b"2")
io.sendlineafter(b": ", target_cookie)
for _ in range(3):
    print(io.recvline().decode())
io.interactive()
```

## 变体与关联

- **块交换/删除**：ECB 下可在同一密文中交换两个已知块（如把 `user=guest` 块换成 `user=admin ` 块），或删除中间块改变解析结构，属于 cut-and-paste 的通用形态。
- **前缀对齐变体**：服务端明文含随机前缀时需先按块对齐探测；含长度字段时需同时伪造长度块。
- **CBC 对照**：CBC 可用 IV 比特翻转/known-plaintext 改指定字节（见 [[crypto-aes-cbc-known-key-constraint-plaintext-forgery]]），但无法像 ECB 那样直接截取密文块生成独立明文块。
- **关联**：ECB 字节逐位 oracle（[[crypto-aes-ecb-byte-at-a-time-hidden-suffix-oracle]]）、固定密钥 ECB 复现密文（[[crypto-aes-fixed-key-ecb-ciphertext-reproduce]]）。

## 检测与防御

- 认证数据不要用 ECB；改用 AES-GCM/ChaCha20-Poly1305 等 AEAD，或 CBC/CTR + HMAC 加密后签名。
- 服务端校验 token 完整性（块数、结构、MAC），失败即拒绝；会话使用服务端存储 + 随机会话 ID。
- 检测：同一 IP 短时间内连续注册多个「填充式」用户名（含大量相同字节）、随后登录 cookie 与任一注册响应密文的子串高度相似。
