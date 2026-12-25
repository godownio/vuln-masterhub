---
id: web-generic-auth-flask-client-session-security-answer-leak
title: Flask 客户端 session 仅签名不加密：解码 Cookie 中存放的密保答案，三步回答后重置任意用户密码
type: scenario
domain: web
path: web/generic/auth
technique: flask-client-session-security-answer-leak-password-reset
tags:
- web
- auth
- flask
- session
- cookie
- password-reset
- security-question
- information-disclosure
- client-side-session
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1417
  verified_at: '2026-12-20T10:03:05+08:00'
  notes: 已对照原文与截图核对：机制、前提、步骤与 PoC 一致；无未验证点
url: /docs/web/generic/auth/web-generic-auth-flask-client-session-security-answer-leak/
draft: false
kb_aliases:
- Flask session 解码 密保答案
- 客户端 session 泄露
- session cookie 明文 密码重置
- flask-session-cookie-manager decode
- 密保问题答案泄露
- 仅签名不加密
---

## 一句话结论

Flask 默认的客户端 session Cookie 只是 itsdangerous 签过名的 `base64url(zlib(JSON)).timestamp.signature`，**只保证完整性、不加密**：攻击者在找回密码流程提交目标用户名后，服务端把该用户的密保问题与答案放进自己的 session 返回；直接 Base64 解码 Cookie 即可读出答案列表，逐题回答到阈值后重设密码，进而用新密码登录接管账号。

## 原理

- **Flask session 的结构**：Flask 默认 `SESSION_TYPE` 为客户端 Cookie session。cookie 值形如 `.eJ...Abc.XYZ`：第一段是 `base64url` 编码（`zlib` 压缩）的 JSON dict，后面是时间戳与 HMAC 签名。签名密钥是 `SECRET_KEY`，负责防篡改；**payload 本身不带加密**，任何人拿到 cookie 都能解码出 JSON 字段（`flask-session-cookie-manager decode -c <cookie>` 可不提供 `-s` 直接输出 payload；`flask-unsign --decode --cookie` 同理）。
- **敏感数据写入了客户端**：该找回密码流程在用户提交用户名后，把重置状态存进 session：`current`（当前问题类型）、`possible`（问题类型列表）、`right_count`/`wrong_count`（已答对/答错计数）、`user_data`（含目标用户的明文答案列表，与 `possible` 的类型一一对应）。
- **为什么是泄露**：服务端把 session 序列化后通过 `Set-Cookie: session=...` 发给浏览器，攻击者手里就有这份密文（其实是明文编码）的副本；签名只说明“服务端确实签发过”，并不阻止攻击者阅读。服务端若把“只有用户自己知道”的答案交给客户端保存，等于把答案公开。
- **重置链条**：知道用户名 → 进入找回密码 → 拿到含答案的 session → 对照问题类型（如“最喜欢的车品牌”→“toyota”）依次作答 → `right_count` 达到阈值（文中为 3 次正确）→ 系统放行设置新密码 → 用新密码登录目标账号。
- **入口用户名**：页面 HTML 注释（如 `<!--Proudly maintained by <name>-->`）暴露了至少一个用户名，可作为重置目标；也可通过注册/登录错误差异枚举。

## 触发条件

- 应用使用 Flask 默认客户端 session（`SESSION_TYPE` 未设置或为 cookie），cookie 可从 `Set-Cookie`/浏览器拿到。
- 找回密码流程把密保答案（或其它本应保密的数据）写入 session，而不是只存服务端状态 ID。
- 密保问答有“答对 N 次即可重置密码”的逻辑，且答案可从上一步 session 中补齐。
- 攻击者知道目标用户名（页面注释、枚举、公开信息）。

## 利用步骤

1. 在登录/找回密码页查看页面源码与注释，寻找用户名线索（如维护者署名），或通过错误提示枚举有效用户名。
2. 打开“忘记密码”，提交目标用户名；此时页面给出第一道密保问题，同时响应 `Set-Cookie` 下发新的 `session` cookie。
3. 抓包取出该 session 值（浏览器开发者工具或 Burp），解码：
   - `python session_cookie_manager.py decode -c "<cookie>"`；
   - 或离线用 `base64.urlsafe_b64decode` + `zlib.decompress` 还原 JSON（见 PoC）。
4. 在 JSON 中找到 `user_data` 里的答案列表，按 `current`/`possible` 的问题类型对应出答案。
5. 逐题提交答案；每次提交后重新解码复核 `right_count` 增长。达到阈值（文中 3 题）后进入改密步骤，设置自己的新密码。
6. 用新密码登录目标账号，访问受限页面验证接管成功。

## PoC

```python
import base64, json, zlib

cookie = "<从 Set-Cookie 复制的 session 值>"
payload = cookie.lstrip('.').split('.')[0]
raw = base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4))
try:
    data = json.loads(zlib.decompress(raw))
except zlib.error:
    data = json.loads(raw)

print(json.dumps(data, ensure_ascii=False, indent=2))
# 典型结构（字段名示意）：
# {"current": "carmake", "possible": ["food","hero","color","carmake"],
#  "right_count": 0, "wrong_count": 0,
#  "user_data": { ...: ["<username>", "<phone>", 0, "<answer1>", "<answer2>", "<answer3>", ...] }}
```

```bash
# 等价工具命令（无需 secret key 即可读出 payload）
python session_cookie_manager.py decode -c ".eJw..."
flask-unsign --decode --cookie ".eJw..."
```

## 变体与关联

- **解码工具**：`flask-session-cookie-manager decode`、`flask-unsign --decode`；离线自己实现 `base64url -> zlib -> JSON`。带前导 `.` 是 zlib 压缩标志；旧版/未压缩 payload 直接 `json.loads`。
- **同类信息泄露**：Flask session 里存放 SECRET_KEY、口令提示、订单金额、角色字段等，都是同一类“客户端可读”问题；例如 [[web-python-framework-flask-secret-key-nonget-branch-session-cookie-leak]]（会话中直接泄露 SECRET_KEY）。
- **签名不等于机密**：拿到 SECRET_KEY 后可进一步伪造 session（[[web-python-framework-flask-session-weak-secret-bruteforce-forge-enum]]、[[ctf-web-flask-secret-key-session-cookie-forge-balance]]）；本卡不需要密钥，只读。
- **同域密码重置缺陷**：[[web-generic-auth-password-reset-session-set-before-security-check]]（找密流程的会话校验缺陷）、[[web-generic-auth-weak-security-question-reset]]（密保弱设计）。
- **边界**：若应用改用 Redis/数据库等服务端 session（cookie 只是 session id），或密保答案只存服务端、页面只回显问题，则本手法不成立。

## 检测与防御

- **根因修复**：不要将密保答案、提示、口令重置状态等敏感数据放进客户端 session；客户端 session 只放不可信、非敏感的流程游标，答案校验全部在服务端完成。
- **重置状态**：用服务端存储的随机 reset token 绑定“用户名/会话/过期时间”，并在校验通过前不向客户端下发答案或题目明细之外的任何数据。
- **加固**：改用服务端 session；Cookie 设置 `HttpOnly`/`Secure`/`SameSite`；重置流程加限速、一次性 token、完成后使旧会话失效。
- **检测**：响应头 `Set-Cookie: session=` 的 payload 中出现 `answer`、`question`、`secret`、明文用户名/手机号；同一 session 在短时间内修改 `right_count` 或连续多次正确提交密保答案；找回密码接口高频调用。
