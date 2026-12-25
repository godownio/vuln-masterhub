---
id: web-generic-auth-client-side-totp-js-secret-replay-pyotp
title: 前端 JS 生成 TOTP 的校验可被复现：共享密钥/digits/interval 在前端泄露，pyotp 按同参数本地生成有效 OTP 绕过二次校验
type: scenario
domain: web
path: web/generic/auth
technique: client-side-totp-js-secret-pyotp-replay
tags:
- auth
- totp
- otp
- mfa
- client-side
- secret-leak
- pyotp
- javascript
- bypass
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1284
  verified_at: '2026-12-15T03:38:27+08:00'
  notes: 已对照原文与图 05/07/10/11 核对：前端 main.js 注释 digits=8/interval=5/window=1、new TOTP(GAXG24JTMZXGKZBU,8).genOTP()、totp.min.js 默认 interval=5、pyotp.TOTP(key,8,interval=5) 生成均一致；无 sources 字段；未实机复现。
url: /docs/web/generic/auth/web-generic-auth-client-side-totp-js-secret-replay-pyotp/
draft: false
kb_aliases:
- TOTP 密钥泄露
- 前端 TOTP 复现
- pyotp 绕过 TOTP
- totp.min.js 密钥
- genOTP 伪造
- 浏览器端 TOTP 校验
---

## 一句话结论

服务端要求每个敏感请求都带 `totp` 参数，但 OTP 实际由**前端 JS 用硬编码共享密钥**计算（如 `new TOTP("GAXG24JTMZXGKZBU", 8).genOTP()`，interval 默认 5；页面注释还写了 `digits=8, interval=5, window=1`）时：密钥与参数对所有客户端可见，攻击者读一遍 JS 就能用 `pyotp.TOTP(key, 8, interval=5).now()` 在本地生成与正常前端一模一样的 OTP，绕过这层二次校验并把带动态码的请求自动化（盲注、sqlmap 代理等）。

## 原理

- **TOTP 只需共享密钥与时间步长**：`TOTP = Truncate(HMAC-SHA-1(K, floor((T - T0) / X)))`，验证方与生成方用同一密钥 K、时间步长 X（秒）、位数 digits——只要这三者一致，任何语言/端都能算出同一时刻的 OTP。
- **前端计算 = 密钥必然泄露**：浏览器要能算出 OTP，JS 里就必须有密钥 K 与参数（`new TOTP(key, digits)`、`totp.min.js` 里的默认 `interval=5`、甚至 source 注释里的 Server Params）。攻击者 `Ctrl-F` 搜 `totp`/`OTP` 即可拿到。
- **服务端校验无绑定**：接口只检查 OTP 是否正确（正确时间窗内），不把它与会话/设备/一次性消费绑定时，攻击者本地生成的 OTP 与合法客户端无法区分。
- **为什么是“绕过”**：TOTP 被设计为“客户端无密钥时无法伪造”的认证因素（如 RSA token 里的种子只在 token 与服务器）；一旦种子放进 JS，MFA 语义退化为“公开参数”。
- 原文接口形如 `GET /shell.php?a=<命令>&totp=<otp>`，前端每次请求都 `new TOTP(KEY, 8).genOTP()` 拼上；攻击者拿到 KEY、digits=8、interval=5 后即可逐请求自动生成，配合 SQL 注入对登录命令做盲注。

## 触发条件

- 接口带 `totp`（或 otp/code）参数校验，OTP 由前端 JS 计算生成。
- 前端可读：页面 JS 含 TOTP 生成逻辑与密钥/参数（totp.min.js / main.js / 注释）。
- 服务端校验不追加强绑定（不绑定会话/设备/一次性消费，时间窗宽 window=1 也更容易命中）。
- 该接口还执行其他敏感动作（登录、命令），OTP 是唯一门槛。

## 利用步骤

1. 在页面 JS 里搜 `totp`/`OTP`/`genOTP`：找到生成调用（如 `new TOTP("GAXG24JTMZXGKZBU", 8).genOTP()`）与库默认值（`totp.min.js` 里 `arguments[0]` 是 digits、`arguments[1] ? args[1] : 5` 即 interval=5），并留意注释里的 Server Params（digits=8, interval=5, window=1）。
2. Python 用相同参数生成：`pyotp.TOTP('GAXG24JTMZXGKZBU', 8, interval=5).now()`；也可在浏览器控制台直接 `new TOTP(...).genOTP()` 对照确认。
3. 每个请求都带上当前 OTP：`?a=login admin <pass>&totp=<now>`；把生成逻辑封装进请求函数/本地代理供盲注脚本或 sqlmap 使用。

## PoC

```python
import pyotp, requests

totp = pyotp.TOTP('GAXG24JTMZXGKZBU', 8, interval=5)   # digits=8, interval=5（totp.min.js 默认）
s = requests.Session()
r = s.get("http://target/shell.php", params={"a": "login admin <password>", "totp": totp.now()})
print(r.text)
```

对照（浏览器控制台，与原文一致）：

```js
new TOTP("GAXG24JTMZXGKZBU", 8).genOTP()      // 每次返回当前 8 位 OTP
new TOTP("GAXG24JTMZXGKZBU", 8).genOTP(5)     // 指定步长 5
```

## 变体与关联

- 同题的 SQL 注入盲注（空格分词 + /**/）见 [[web-generic-sqli-space-delimited-command-parser-comment-space-totp]]。
- 同样“客户端持有校验密钥”的思路：前端生成签名/验证码、JS 里硬编码 API key 的校验均可按同法本地复现。
- 若服务端用自定义 OTP 算法（非标准 TOTP），按前端库（如 totp.min.js 的 HMAC-SHA1 + 截断）在本地重写即可。

## 检测与防御

- 检测：前端源码出现 TOTP 密钥/生成调用；同一 OTP 被多账号/多 IP 复用或参数与时间窗统计异常。
- 防御：TOTP 密钥绝不能下发前端——OTP 只能在服务端生成或验证（种子存服务器，通过标准验证器 App/硬件 token 持有）；OTP 与会话/操作绑定并一次性消费；限制时间窗（window=0/1）与尝试频率；对高敏操作再要求 password/WebAuthn 等强因素。
