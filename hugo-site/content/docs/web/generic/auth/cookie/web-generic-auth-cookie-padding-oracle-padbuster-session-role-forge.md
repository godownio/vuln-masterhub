---
id: web-generic-auth-cookie-padding-oracle-padbuster-session-role-forge
title: 加密 Cookie 的 Padding Oracle 伪造：PadBuster 必带 PHPSESSID 保持同一会话（否则解出乱码），解出 base64 JSON 后改 role=admin 再 -plaintext 加密回填
type: scenario
domain: web
path: web/generic/auth/cookie
technique: cookie-padding-oracle-padbuster-session-role-forge
tags:
- web
- auth
- cookie
- padding-oracle
- cbc
- padbuster
- session
- role-forgery
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1429
  verified_at: '2026-12-20T15:07:11+08:00'
  notes: 已对照原文与图19-23核对：padbuster 解密需带 PHPSESSID、块长 8、明文 {"user":"qq","role":"user"} + 5x0x05、-plaintext 加密改 role=admin、cookie 40 字节=8 IV+4x8 均一致；base64/长度复算通过
url: /docs/web/generic/auth/cookie/web-generic-auth-cookie-padding-oracle-padbuster-session-role-forge/
draft: false
kb_aliases:
- Padding Oracle Cookie 伪造
- PadBuster cookie
- PHPSESSID 保持会话 padding oracle
- 加密 cookie 改 role admin
- padbuster -plaintext 加密
---

## 一句话结论

登录后拿到的 Cookie 是 URL 编码的 base64 密文（CBC 分组加密的 JSON，如 `{"user":"…","role":"user"}`），服务端解密填充失败与正常页面的响应可区分 → padding oracle；用 PadBuster 解密时必须在 `--cookie` 里同时带上会话 Cookie（PHPSESSID）保持同一会话，否则每次请求都是新会话、响应签名不稳定，解出的中间值全是乱码；带齐后解出 JSON，把 `role` 改成 `admin`，再用 PadBuster `-plaintext` 重新加密得到新 Cookie，替换即进入管理员 profile 拿到 flag。

## 原理

- **CBC padding oracle**：`P_i = D(C_i) XOR C_{i-1}`；逐字节改写密文前一块，服务端 PKCS#7 去填充会报错（如 500 Insecure padding 之类）或成功，二值反馈可恢复中间值 `D(C_i)`，不用密钥即可解密任意密文；同理可反向构造解密结果为指定明文的密文（PadBuster Encrypt Mode）。
- **Cookie 形态**：本例 Cookie 值 base64 后 URL 编码（`%2F`、`%3D`），解码后为 `IV(8 字节) || 4×8 字节密文`——分组块长 8（PadBuster 第 3 参数传 8；AES 等 16 字节块分组则传 16），明文 32 字节为 `{"user":"qq","role":"user"}` 加 5 字节 PKCS#7 填充 `05×5`。
- **会话 Cookie 的关键性**：直接 `padbuster <url> <cipher> 8 --cookie "enc=..."` 时，请求不带 PHPSESSID，PHP 每次都新建会话，页面/错误响应随会话漂移，PadBuster 自动 Response Analysis 会把"正常"响应误判为有效填充，算出错误的中间值 → 解密结果乱码。把登录后的全部 Cookie（加密 Cookie + PHPSESSID，实测带上 PHPSESSID 即可）放进 `--cookie`，响应稳定为「正常 200/3849 字节」vs「填充错 500/2203 字节」两类，oracle 才成立。
- **提权**：明文是服务端信任的 JSON 状态，改了 `role` 服务端只解密不验签 → 任意角色。
- **同链观察点**：注册页/登录页的用户名枚举（注册已存在用户名报 "USERNAME EXISTS"）只是辅助；真正突破口是登录后 Cookie 的密文形态（base64、无 MAC、全 URL 编码）。

## 触发条件

- 登录后 Cookie 是 base64（常 URL 编码）密文、长度按 8/16 字节分组，解码后无结构；
- 服务端对填充错误的响应/状态码与正常响应可区分（PadBuster 可自动识别）；
- Cookie 明文承载权限字段（role/admin 等 JSON）；
- 攻击者可携带自己的会话 Cookie 发请求（能持续保持登录会话）。

## 利用步骤

1. 登录后抓包看 Cookie：base64 解码确认是密文（如 40 字节：8 字节 IV + 32 字节密文）；同时记下 PHPSESSID 等会话 Cookie。
2. 解密（Decrypt Mode）：
   `padbuster <url> <URL编码的密文> 8 --cookie "encCookie=<密文>; PHPSESSID=<会话>"`
   出现 Response Analysis 时选推荐类别（500/2203 一类为填充错误）；得到明文 `{"user":"…","role":"user"}`。
3. 改明文 `role` 为 `admin`，构造等长（余下用新填充对齐）目标 JSON。
4. 加密（Encrypt Mode）：同一 URL 与密文块长，加 `-plaintext '{"user":"qq","role":"admin"}'` 得到新密文。
5. 用新密文替换 Cookie 请求 profile → 响应出现 Admin 与该用户 flag。

## PoC

```bash
# 解密：注意 --cookie 里要带加密 Cookie 本身 + PHPSESSID（不带会话 cookie 会解出乱码）
padbuster http://target/profile.php \
  '0lmHd9%2FcTX0Vak4CqgLiavL0Ard%2BFF471QQ5LvkQleBTfmVLxJsvRA%3D%3D' 8 \
  --cookie "enc=0lmHd9%2FcTX0Vak4CqgLiavL0Ard%2BFF471QQ5LvkQleBTfmVLxJsvRA%3D%3D; PHPSESSID=<sessid>"
# 明文: {"user":"qq","role":"user"}

# 加密改后的 JSON（同一请求与块长）
padbuster http://target/profile.php \
  '0lmHd9%2FcTX0Vak4CqgLiavL0Ard%2BFF471QQ5LvkQleBTfmVLxJsvRA%3D%3D' 8 \
  --cookie "enc=0lmHd9%2FcTX0Vak4CqgLiavL0Ard%2BFF471QQ5LvkQleBTfmVLxJsvRA%3D%3D; PHPSESSID=<sessid>" \
  -plaintext '{"user":"qq","role":"admin"}'
# 用输出的新密文替换 Cookie 重放
```

## 变体与关联

- 原理与加解方向：[[crypto-aes-cbc-padding-oracle-arbitrary-plaintext-encryption]]（AES-CBC padbuster 原理，16 字节块）；
- 其他加密 Cookie 攻击：[[web-generic-auth-cookie-cbc-bitflip-iv-first-block-role-forgery]]（位翻转首块）、[[web-generic-auth-cookie-json-session-base64-char-bruteforce-admin-flag]]（按字符位爆破）。
- 排错：解密乱码首先怀疑是否带了 PHPSESSID/保持会话；其次确认块长（8 vs 16）与 Cookie 是否每请求重新加密；若服务端每次会话名 cookie 都变，需固定同一会话再测。
- 边界：服务端加 HMAC/验签（Encrypt-then-MAC）或统一错误响应/恒时处理则 oracle 不成立。

## 检测与防御

- 防御：加密 Cookie 加 HMAC 验签（先验签再解密）；错误统一化（填充错/解析错返回同一响应与状态码）；会话状态放服务端而不是客户端密文。
- 检测：同一密文在短时间内被高频提交且触发成对不同的错误响应（填充错误计数异常）；对 `padbuster` 默认 UA/请求节奏告警。
