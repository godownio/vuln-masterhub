---
id: web-generic-auth-cloudweb-oa-login-aes-decrypt-failure-plaintext-fallback
title: 云网OA 登录 AES 解密失败只记日志不抛异常：明文口令原样进入认证比对，前端加密形同虚设
type: scenario
domain: web
path: web/generic/auth
technique: login-aes-decrypt-exception-plaintext-fallback
tags:
- java
- spring-security
- login
- aes
- plaintext-fallback
- weak-encryption
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1083
  verified_at: '2026-12-12T18:04:45+08:00'
  notes: 已对照原文及全部33图核对：LoginAuthenticationProvider 中 AesUtil.aesDecrypt 位于 try 内、catch 仅 LogUtil.error 不抛异常（注释自述应抛异常否则以明文尝试登录），随后 md5 比对；明文 pwd=111111 登录返回 code 200 与 Bearer 认证头，与截图一致；无版本/CVE；无赛事名
url: /docs/web/generic/auth/web-generic-auth-cloudweb-oa-login-aes-decrypt-failure-plaintext-fallback/
draft: false
kb_aliases:
- 登录框弱加密
- AesUtil.aesDecrypt 异常吞噬
- 明文口令绕过前端加密
- LoginAuthenticationProvider 缺陷
---

## 一句话结论

云网OA 的 `LoginAuthenticationProvider#authenticate` 在取到表单口令后调用 `AesUtil.aesDecrypt(password, pwdAesKey, pwdAesIV)` 做前端加密还原，但整个解密包在 `try { ... } catch (Exception e) { LogUtil.error(e); }` 里——解密失败只记录日志、不抛异常，`password` 保持为客户端提交的原始值继续参与认证比对（`userDetailsService.loadUserByUsername` 后 `md5` 对比）；因此攻击者直接提交明文口令（或任何解不开的字符串）即可正常登录：前端 AES 加密完全可绕过，脚本爆破/凭据填充也不需要还原加密逻辑。

## 原理

- **失败回退明文**：`password = AesUtil.aesDecrypt(password, ...)` 位于 try 块内；当输入不是合法密文（Base64/长度/填充错误）时抛异常被 catch 吞掉，`password` 仍是请求里的原值。代码注释里作者自述“如果出错，其实应该抛出异常，否则仍会以接收到的明文尝试登录”。
- **比对逻辑**：随后按 `username` 查 `User`，加载 `UserDetails`，用 `userDetails.getPassword()` 与 `DigestUtils.md5DigestAsHex(password.getBytes())` 比对——只要提交的明文等于真实口令的 md5 原像（即口令本身），校验通过。
- **前端加密的真实作用**：服务器要求密文只是前端 JS 的约定；后端没有“必须为密文”的强校验，所以任何直接构造请求的工具（curl/Burp/爆破脚本）都可以提交明文。
- **影响**：登录接口的加密传输保障失效；结合弱口令/喷洒时省去加密步骤；也意味着抓到的加密口令可被替换为明文重放。

## 触发条件

- 目标使用该登录实现（Spring Security 自定义 `AuthenticationProvider` + 前端 AES 加密约定）。
- 服务端解密失败分支被 catch 且不终止认证流程。
- 认证比对基于提交值（md5(明文)），不额外校验密文格式。

## 利用步骤

1. 抓取正常登录请求，确认 `pwd` 字段为 Base64 形态的 AES 密文。
2. 把 `pwd` 改成明文口令（如 `111111`）直接提交 `POST /oa/doLogin.do`。
3. 观察响应：`code:200` 且返回 `Authorization: Bearer ...` 与跳转地址，即登录成功。
4. 用该明文提交方式编写爆破/填充脚本，无需实现前端加密。

## PoC

```http
POST /oa/doLogin.do HTTP/1.1
Host: <target>
Content-Type: application/x-www-form-urlencoded
Cookie: skinCode=lte

name=admin&pwd=111111&validateCode=&mainTitle=&form_token=<页面 token>&isSavePwd=on
```

响应（节选）：

```json
{"ret":0,"code":200,"Authorization":"Bearer eyJ...","redirect":"lte/index.do?mainTitle=...&mainPage=admin/flow_predefine_frame.jsp"}
```

## 变体与关联

- 变体：解密失败返回原文、解密异常使用默认 key/IV、前端加密 key 硬编码在 JS 中，均等价于“加密可绕过”。
- 关联：口令重置/响应篡改类登录绕过卡；本卡是“加密降级为明文”的认证缺陷，不依赖具体算法弱点。
- 边界：需要服务端确实以 md5(明文) 或等价方式比对；若后端只接受固定密文格式则本卡不成立。

## 检测与防御

- 代码：解密失败必须抛 `BadCredentialsException` 终止流程；认证只接受已校验的密文格式（前缀/长度/时间戳）。
- 协议：不要用“前端加密”替代 TLS；如需抗重放，加入 nonce/时间窗并在服务端校验。
- 检测：登录请求 `pwd` 字段非 Base64/固定长度时的失败日志应告警；同一账号大量“解密失败但仍尝试认证”的请求。
