---
id: web-generic-auth-password-recovery-answer-md5-hash-login
title: 密保找回接口回显密保答案与 MD5 密码哈希：登录包以哈希替换密码直接登录
type: scenario
domain: web
path: web/generic/auth
technique: password-recovery-answer-md5-hash-disclosure
tags:
- web
- auth
- password-recovery
- security-question
- client-side-validation
- password-hash
- md5
- account-takeover
- business-logic
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V943
  verified_at: '2026-11-18T01:59:59+08:00'
  notes: 已对照原文与图01-13（06/09为无关表情包）核对：ComPasswordBackQueryCmd 响应含明文 answerOne/Two/Three，ComExtUserQueryCmd 响应 pwd 为32位MD5，登录包 pwd 替换哈希后登录成功；dedup_review 成立，与置空绕过明文回显卡非同一条链（本卡为答案明文下发+前端本地校验、哈希当凭据）。未验证点：未复跑；原文未给受影响版本，未设 versions；图07查询哈希与图08登录哈希值不同（疑为不同账号截图），不影响手法成立；frontmatter 无 sources。
url: /docs/web/generic/auth/web-generic-auth-password-recovery-answer-md5-hash-login/
draft: false
kb_aliases:
- 密保答案明文回显
- 本地校验密保答案
- ComPasswordBackQueryCmd
- ComExtUserQueryCmd
- MD5 密码哈希回显
- 登录包替换密码哈希
- Web 层 pass-the-hash
---

## 一句话结论

找回密码的“密保找回”流程把用户的密保问题与答案一并明文下发给前端、并在浏览器本地校验，同一流程后续的用户信息查询接口还会返回用户记录中的 MD5 密码哈希；攻击者只需知道用户名，既能直接用回显的答案通过密保验证改密，也能在登录抓包里把密码字段替换成泄露的 MD5 哈希直接登录。

## 原理

- **密保答案随问题一起返回**：提交用户名后，服务端查询接口（原文为 `ComPasswordBackQueryCmd`）的响应 `rows` 中同时包含 `questionOne/questionTwo/questionThree` 与 `answerOne/answerTwo/answerThree` 字段，答案以明文出现在响应里。前端 JS 拿用户输入与响应中的答案本地比对，“校验”完全发生在客户端，服务端在重置密码时并不再次验证密保答案。
- **用户查询接口回显密码哈希**：找回流程继续发起用户信息查询（原文为 `ComExtUserQueryCmd`），响应把整条用户记录序列化返回，其中 `pwd` 字段是 32 位 MD5 密码哈希。服务端把数据库对象直接交给前端，没有做字段裁剪。
- **登录接口接受哈希作为凭据**：该类系统登录时由前端先对密码做 MD5（请求中可见 `pwdRulesTrue=0` 之类的已处理标志），服务端拿提交值与库中 MD5 比较。也就是说“哈希”本身就是可用的登录凭据，把抓包中的密码参数替换为泄露哈希即可通过认证，等效于 Web 层的 pass-the-hash。
- **为什么成立**：服务端把凭据校验外包给了客户端（密保答案校验、密码预处理），同时又把敏感字段（答案、pwd 哈希）原样下发给客户端。两个错误叠加后，攻击面从“猜密码”降为“只知用户名”：答案可直接读出，哈希可直接当密码提交。

## 触发条件

- 系统提供密保问题找回密码功能，且密保问题与答案由同一接口返回、由前端 JS 本地校验。
- 找回流程中的用户信息查询接口把 `pwd` 等敏感字段序列化到响应中。
- 登录接口接受前端哈希后的密码（或直接比对 MD5 值），即哈希可作凭据。

## 利用步骤

1. 在找回密码页选择“通过密保问题找回”，输入已知用户名并提交；原文先经 `yx.jsp` 以 `userId` 参数提交用户名。
2. 在 Burp 中观察找回流程请求：`ComPasswordBackQueryCmd` 的响应含明文密保答案；继续放行后续请求，`ComExtUserQueryCmd` 的响应 `rows[0].pwd` 为 32 位 MD5 哈希。
3. 路径一（密保改密）：直接使用响应中回显的答案通过本地校验，进入设置新密码步骤完成改密。
4. 路径二（哈希登录，原文采用）：回到登录页输入用户名和任意密码，抓包后将密码参数替换为泄露的 MD5 值并放行，登录成功。
5. 登录后在系统内继续做信息收集（例如用 Burp 全流量搜索 Config 关键字定位配置文件）。

## PoC

```http
# 1) 找回入口提交用户名
GET /<app>/jsp/ext/onlineservice/comm/password/yx.jsp?userId=<urlencode(用户名)>

# 2) 密保问题查询：响应 rows 中 answerOne/answerTwo/answerThree 为明文答案
POST /<app>/command/ajax/<pkg>.password.cmd.ComPasswordBackQueryCmd

# 3) 用户信息查询：响应 rows[0].pwd 为 32 位 MD5 密码哈希
POST /<app>/command/ajax/<pkg>.extuser.cmd.ComExtUserQueryCmd

# 4) 登录包：密码字段替换为上述 MD5 哈希（保留原有 pwdRulesTrue/验证码参数）
POST /<app>/<login-endpoint>?loginType=som
userId=<用户名>&pwd=<泄露的MD5哈希>&pwdRulesTrue=0&inputcode=<验证码>
```

原文中第 4 步替换后登录成功；账号口令我方未持有，PoC 用占位符。

## 变体与关联

- 与“密保答案参数置空绕过”（服务端空值即通过）不同：本场景是答案明文下发 + 客户端校验，无需猜测或置空。
- 与“用户信息接口越权读密码哈希”（需要构造 IDOR）不同：本场景的哈希由找回流程正常接口主动返回，前置条件仅用户名。
- 若泄露的是 bcrypt 等强哈希，不能直接当密码提交，只能离线破解；本场景能直接登录的前提是登录协议本身以 MD5 值作为凭据。同源系统若登录改用明文+服务端哈希，则只剩离线爆破价值。

## 检测与防御

- 密保答案绝不下发前端；校验必须在服务端完成，且同一账号限次、失败锁定。
- 接口响应按白名单裁剪字段，用户对象不得包含 `pwd`、密保答案等敏感属性。
- 登录改由服务端对明文口令做加盐哈希（bcrypt/Argon2）比对，禁止“提交哈希值即认证”；全站 HTTPS 并加登录风控。
- 监测同一用户名在找回流程后的异常登录、密码参数长度异常（32 位十六进制）等特征。
