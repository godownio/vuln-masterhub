---
id: web-generic-auth-sqli-hash-passthehash-same-cipher-transit-stored-login
title: SQLi 只拿到密文也能登录（传输与存储密文一致）：前端把口令哈希后提交、后端直接与库内哈希比对，这样拖库拿到的口令摘要无需破解即可当密码重放登录
type: scenario
domain: web
path: web/generic/auth
technique: sqli-leaked-client-side-hash-passthehash-login
tags:
- web
- auth
- sqli
- pass-the-hash
- hashed-password
- replay
- login
- encrypted-transport
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1282
  verified_at: '2026-12-15T03:23:57+08:00'
  notes: 已对照原文全文与 14 个图片（含 03/04.gif 两幅正确/错误数据流图）核对：前端哈希提交、后端直接与库内哈希比对（传输与存储密文一致）时拖库所得摘要可直接重放登录的论述与原文一致；原文为随笔综述无产品版本，affected_versions 留空正确。dedup 其余候选仅 related，非重复。
url: /docs/web/generic/auth/web-generic-auth-sqli-hash-passthehash-same-cipher-transit-stored-login/
draft: false
kb_aliases:
- 传输与存储密文一致
- 密文登录
- SQLi 拖出密文直接登录
- 口令哈希重放
- 前端哈希 pass-the-hash
- 加密传输口令复用
- hash==hash 登录
---

## 一句话结论

按合规要求"口令不得明文传输"时，常见错误实现是前端先对密码做哈希再提交，后端拿收到的哈希**直接和数据库里存的哈希值比较**（传输与存储的密文一致、hash==hash）；这种情况下 SQLi 读出数据库里的加密密码后，攻击者不需要解密/爆破——把这条密文字符串原样当 `password` 字段提交就能通过校验登录，口令哈希本身变成了可直接重放的凭证。

## 原理

- **合规带来的新攻击面**：依符合性评测要求，Web 传输内容应加密（账号、密码不明文传输）。于是很多系统把"加密"做在了前端——浏览器 JS 先把口令做哈希后提交。
- **正确 vs 错误的数据流**（原文用两幅流程图对比）：
  - 正确：前端做处理 → 后端再做处理（服务端加盐/再哈希）→ 与数据库内容匹配。此时前后端看到的密文形式不同，SQLi 读出的库内密文不能直接拿来登录，攻击者"获取密文后需要进一步解密"。
  - 错误：前端做处理后，后端直接与数据库内容匹配（`password == password`）。传输提交的密文 = 库内存储的密文。
- **为什么成了 pass-the-hash**：认证本质是比对字符串；若两边同形，库里的 `password` 列值就是有效凭证。攻击者经 SQLi（或其他读库手段）拿到管理员口令摘要后，构造 `username=admin&password=<库内摘要>` 的登录请求即可，无需破解 MD5/SHA。
- **风险放大**：很多系统把登录口令存成无盐哈希、明文比较无挑战-响应（提交的哈希可直接重放，无 nonce/时间戳绑定），拖库即可登陆。

## 触发条件

- 登录接口的 `password` 字段是前端计算的口令摘要（JS 哈希/加密），后端直接用收到的值与库内值比较，无服务端再处理。
- 攻击者能读库（SQLi 或其他漏洞）并拿到目标账号（管理员优先）的密码摘要。
- 登录协议可原样重放该摘要（无一次性 challenge/nonce、无时间戳签名等绑定）。

## 利用步骤

1. 抓登录请求，确认 `password` 字段是密文/摘要而不是明文（例如长串 hex）。原文示例请求里 `password` 为长 hex 字符串。
2. 通过 SQLi 枚举出 `admin` 表，dump 出管理员行的 `username` 与 `password` 摘要。
3. 直接构造登录请求：`username=<admin>&password=<dump 出的摘要>`（前端再做一次哈希会算错，所以要用抓包/重放工具把前端处理后的密文直接替换成库内摘要）。
4. 服务端比较通过 → 以管理员身份登录，无需爆破。

## PoC

原文未给完整在线 PoC，最小化形态（以重放库内摘要为核心）：

```
POST /login HTTP/1.1
Content-Type: application/x-www-form-urlencoded

username=admin&password=<dump 出的 password 列原值>
```

（如果用浏览器登录，可在抓包工具中把 `password` 参数改成库内摘要后放行；页面 JS 的哈希只需绕过或用中间人代理改写请求。）

## 变体与关联

- **同族"拖库凭证直接复用"**：[[web-generic-auth-db-session-table-cookie-login]]（SQLi 拖出 session 表复用高权限用户的 session 值作 Cookie 登录）；本条复用口令摘要而非会话。
- **同文其他 SQLi 攻击面**：数据库操作日志表的 `Referer`/`X-Forwarded-For` 头注入（已有 [[web-generic-sqli-http-header-injection]] 覆盖，未另建卡）；`phpcms v9_session` 表存 `PHPSESSID`/`pc_hash` 的 session 复用（已有 [[web-generic-auth-db-session-table-cookie-login]] 覆盖，未另建卡）。
- **正确实现建议**：服务端必须对收到的凭证再做处理（如服务端加盐哈希/比对 bcrypt）；或使用挑战-响应（随机 nonce 参与摘要），让库内摘要不能直接重放。
- **边界**：依赖后端直接比较前端密文；若前端哈希加了随机 salt 或后端二次处理，则此法失效。

## 检测与防御

- **修法**：拒绝"传输密文即存储值"的设计——前端加密仅能保护传输，认证比较必须发生在服务端对原始秘密的再处理后；口令用带盐慢哈希（bcrypt/argon2）存储并做服务端校验。
- **登录协议**：引入服务端下发的随机 challenge（nonce），把挑战并入摘要，防止摘要重放。
- **检测**：登录请求的 `password` 值长度/格式异常（像哈希而非用户输入）；抓包里出现库里原样摘要的登录尝试；SQLi 告警后短时间内管理员账号登录。
- **纵深**：SQLi 修复是根本；即使拖库也因加盐慢哈希而无法直接复用。
