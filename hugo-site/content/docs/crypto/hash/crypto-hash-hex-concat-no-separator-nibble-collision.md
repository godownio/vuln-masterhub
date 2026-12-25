---
id: crypto-hash-hex-concat-no-separator-nibble-collision
title: 无分隔符 hex 拼接哈希碰撞：s2h=join(hex(ord(c))[2:]) 时 admi\x06\x0e 与 admin 同哈希（变长编码非单射）
type: scenario
domain: crypto
path: crypto/hash
technique: hex-concat-no-separator-nibble-collision
tags:
- crypto
- hash
- collision
- hex-encoding
- canonicalization
- signature
- admin-bypass
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1392
  verified_at: '2026-12-19T18:58:43+08:00'
  notes: 已对照原文核对：s2h(s)=join(hex(ord(c)).replace("0x","") for c in s) 对 admi\x06\x0e 逐字符 hex 为 61 64 6d 69 6 e 拼成 61646d696e，与 admin（61 64 6d 69 6e）同串同哈希，可绕过按 s2h 文本比较的 admin 判断拿到 admin 的 (r,s) 凭证，与原文（含“将6e连接起来”）一致；卡内通用构造与边界为合理推理。dedup 复跑仅命中自身（trigram 1.0），related 均为不同链。无比赛名/来源 URL/文章 ID 泄漏。
url: /docs/crypto/hash/crypto-hash-hex-concat-no-separator-nibble-collision/
draft: false
kb_aliases:
- s2h 碰撞
- 无分隔符 hex 拼接
- hex 拼接哈希碰撞
- hex(ord(c)).replace("0x","") 碰撞
- nibble 拆分碰撞
- admin 同哈希伪造
---

## 一句话结论

若自定义哈希写成 `def s2h(s): return ''.join([hex(ord(c)).replace('0x','') for c in s])`（每字符转 hex 去 `0x` 后直接拼接、无分隔符也不定宽），编码就不是单射：`admi\x06\x0e` 逐字符 hex 为 `61 64 6d 69 06 0e` → `"61646d696e"`，与 `admin`（`61 64 6d 69 6e` → `"61646d696e"`）完全同串同哈希；用 `admi\x06\x0e` 可绕过按 s2h 文本比较的 admin 判断，在签名场景里冒充 admin 拿到其签名凭证。

## 原理

- **编码非单射**：`hex(ord(c))[2:]` 对 `<0x10` 的字符只产生 1 个 nibble（如 `\x06`→`"6"`、`\x0e`→`"e"`），对 `>=0x10` 产生 2 个 nibble；各字符结果直接 `join` 无分隔符，于是 nibble 可以跨字符重新切分，多个不同字符串映射到同一 hex 串。
- **构造碰撞**：目标 `admin` 的 hex 串 `61646d696e` 共 10 nibble；按 nibble 重新分组：`61 64 6d 69 6 e` → 前四个 2-nibble 组得 `a d m i`，剩下单 nibble 组各补成一个字节 `0x06`、`0x0e` → 字符串 `admi\x06\x0e`。断言 `s2h('admi\x06\x0e') == s2h('admin') == '61646d696e'`。
- **通用做法**：把目标 hex 串任意切成 1~2 nibble 的组，每组 `int(g,16)` 作为一个字符（避开 NUL/传输会剥除的字节即可），即得等价碰撞串；如果原串仅含宽字符/目标含前导 0 也可反向扩展。
- **为什么能骗过校验**：校验若比较 `s2h(输入)` 与预存的 `s2h('admin')`（或按 s2h 值作为键/签名消息），比较双方相等但原串并不相等；`s2h` 输出的文本不含控制字符，看日志也难以发现。
- **原文场景**：一个 ElGamal 签名/登录服务用 `s2h` 处理用户名，提交 `admi\x06\x0e` 被当作 admin 通过，直接拿到 admin 的 `(r, s)` 签名凭证，进而获取 flag（出题人疏忽点在 s2h 本身而非 ElGamal forge 部分）。

## 触发条件

- 目标使用“逐字符 hex 去 `0x` 后直接拼接”的自定义哈希/规范化函数（或等价的可变长度无分隔编码，如十进制 ord 拼接、消息边界滑移的 `join(str(ord(c)))`）。
- 身份/签名/权限判断基于该函数的输出比较（`s2h(user) == s2h('admin')`），或签名消息由它构造。
- 攻击者可提交含控制字符（`\x01`~`\x1f` 等）的字符串，传输与存储不会剥除/转义这些字节（JSON `\u0006`、原始 POST、二进制字段均可携带）。
- 原文场景额外要求服务对通过 admin 校验的用户返回/签发凭证。

## 利用步骤

1. 审计到 `s2h(s) = ''.join([hex(ord(c)).replace('0x','') for c in s])`，确认目标串（如 `admin`）的 hex 串。
2. 把目标 hex 串按 2/1 nibble 重切，构造碰撞串：`61646d696e` → `61 64 6d 69 6 e` → `admi\x06\x0e`；本地断言 `s2h(fake)==s2h('admin')`。
3. 用该碰撞串作为 username 调登录/注册/签名申请接口（保留 `\x06\x0e` 原始字节，不被 URL/表单过滤）。
4. 服务端 `s2h` 后判为 admin，返回 admin 凭证 `(r,s)`；持其访问 admin 接口取 flag（或按题意做 ElGamal forge 的后续步骤）。

## PoC

```python
def s2h(s):
    return ''.join([hex(ord(c)).replace('0x', '') for c in s])

fake = 'admi\x06\x0e'
assert s2h(fake) == s2h('admin') == '61646d696e'
print(repr(fake), '->', s2h(fake))
```

```text
# 通用构造：目标 hex 串 T = hexstring(target)
# 把 T 切成若干 1~2 位 nibble 片段 g_i（2 位片段 0x10~0xff，1 位片段 0x0~0xf）
# fake = ''.join(chr(int(g, 16)) for g in g_i)
```

## 变体与关联

- 同源的“拼接边界歧义”：[[crypto-hash-md5-concat-ambiguity-signature-reuse]]（`md5(a||b)` 无边界）；本卡是 hex 编码层的 nibble 边界滑移。
- 无分隔符哈希拼接的字段边界滑动（`md5(secret+param+action)` 改 `param` 吸收 `action`）属同一“非前缀码”思想，可在长度扩展/签名绕过卡中对照。
- 若函数用 `hex(ord(c))` 未去掉 `0x`（含 `0x` 分隔）或逐字符 `%02x` 定宽，则 nibble 对齐固定，此碰撞不成立；此时可考虑前导 0/宽字符等其它非单射源。
- 若校验同时检查 `isinstance`/长度或对输入做 `str.isascii()`，需要换 1-nibble 组全用 `\x00`~`\x0f` 等合规字符。

## 检测与防御

- 不要把 `join(hex(ord(c)))` 这类自定义编码当哈希；用标准 `hashlib`（md5/sha256）并明确字节编码（utf-8）。
- 若需文本规范化，使用定宽、带分隔符或长度前缀的编码（`'%02x'`、JSON、HMAC 输入长度前缀），确保编码单射。
- 校验前对用户名字符集做白名单（仅允许可见字符），拒绝控制字符/非预期 Unicode。
- 检测：请求中出现 `\x00`~`\x1f` 控制字节的“用户名”；服务端比较走的是自定义 hex 拼接函数；审计代码中 `hex(ord` / `.replace('0x','')` 模式。
