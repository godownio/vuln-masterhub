---
id: web-python-framework-redis-lua-fstring-session-cookie-injection
title: Python f-string 拼接 Redis Lua 脚本致 Lua 注入：cookie 里的 session id 未过滤直接拼进脚本，用引号闭合注入 redis.call("set",...) 给任意 session 键赋值
type: scenario
domain: web
path: web/python/framework
technique: redis-lua-fstring-session-id-injection
tags:
- python
- flask
- redis
- lua
- injection
- session
- f-string
- code-injection
- source-audit
- web
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1449
  verified_at: '2026-12-21T02:14:05+08:00'
  notes: 已对照原文第一道 Web 题文字（python3.6 f-string、session 可控拼进 Lua、redis.call 给自定义 session 赋值）与图 01 Burp（cookie 中注入 redis.call(...string.char(...)...) 后 Set-Cookie 回显、POST /admin/system/refresh_session/ 返回 status success）核对一致；卡内以 session 键/前缀占位、未含目标与真实键名；原文未给组件版本；dedup 除自身外候选（django signed cookies 0.8641、redis-save-overwrite 0.8548、shiro/tomcat redis session 等）均不同机制，dedup_review 成立；未本地复现。
url: /docs/web/python/framework/web-python-framework-redis-lua-fstring-session-cookie-injection/
draft: false
kb_aliases:
- Redis Lua 注入 session
- f-string 拼 Lua 脚本
- session id 拼接 恶意代码
- redis.call 写任意 session
- Lua 脚本注入 cookie
---

## 一句话结论

应用用 Python 3.6 的 f-string 把 cookie 中的 session id 直接拼进 Redis Lua 脚本再执行，session id 未做白名单/类型校验：攻击者在 cookie 里用 `"` 闭合 Lua 字符串、追加 `redis.call("set","<自定义 session 键>",<字符串>)`，即可在 Redis 里给攻击者自己命名的 session 键写入任意值，获得一个自己可控的会话，进行未授权访问与操作。

## 原理

- **Redis Lua 的能力**：脚本经 EVAL/EVALSHA 在 Redis 内执行，`redis.call()` 可读写任意键（仅受 Redis ACL 约束）；若脚本源码里混入用户输入，就能注入任意 Redis 命令。
- **f-string 拼接**：Python 3.6 起支持 f-string，若代码写成 `f'return redis.call("get","session:{sid}")'` 之类，cookie 里的 session id 会原样成为 Lua 源码的一部分。
- **注入方式**：把 session id 改成 `<原 uuid>".redis.call("set","session:<name>",<Lua 表达式>).."`——第一个 `"` 闭合原字符串，`..` 连接回原表达式尾部，使整段脚本仍是合法的 Lua 表达式；`<Lua 表达式>` 可用 `string.char(...)` 逐字符拼出目标字符串，避免在 payload 里直接出现引号和特殊字符。
- **给「自己命名的 session」赋值**：注入的 `redis.call("set", ...)` 直接写任意 session 键，值可以是攻击者构造的会话内容；随后带着该键访问应用，应用读到攻击者投毒后的会话数据，按正常流程通过登录态判断 → 伪造/接管会话。
- **入口链**：源码泄露（`www.zip`）→ 审计时发现 whitelist 里有一个外网 IP，直接访问该 IP 的 Flask 默认端口 5000（绕开前置 nginx 反代，服务开 debug 模式）→ 审计 `app.debug` 相关代码，发现使用 Redis Lua 且可控制 session 拼接恶意代码。
- **与装饰器顺序问题叠加**：同应用里管理路由的 `@login_required` 写在 `@app.route` 之上导致鉴权失效（见关联卡），未授权即可触发这些接口。

## 触发条件

- 应用把用户可控字符串（session id / cookie / 参数）用 f-string 或 `%`/`+` 拼接进 Redis Lua 脚本（`eval`、`register_script` 等）。
- Redis 未启用严格 ACL，允许 Lua 调用 `set` 等写命令。
- 应用按 cookie 中的 session id 从 Redis 读会话并信任其中内容。

## 利用步骤

1. 源码泄露拿到应用源码：找 `redis` 客户端与 `eval`/`register_script` 调用，确认 Lua 源码由 f-string 拼入 cookie 字段（session id）。
2. 找到直达后端的入口：源码 whitelist 里的外网 IP → 访问该 IP 的 Flask 默认端口 5000（debug 模式）；或通过正常前端进入同一接口。
3. 构造 cookie：`sid=<uuid>".redis.call("set","session:<name>",string.char(...)..string.char(...)).."`，其中 `<name>` 为攻击者自定义 session 键，值用 `string.char` 构造。
4. 发送携带该 cookie 的请求（如 `POST /admin/system/refresh_session/`），触发 Lua 脚本执行；响应 Set-Cookie / 页面会体现注入结果。
5. 用 `session:<name>`（按应用约定的 cookie 名）作为会话访问应用，以被投毒的会话内容完成未授权操作（若对应路由鉴权装饰器顺序写错则更直接）。
6. 若造成 RCE（例如会话内容被反序列化/求值），继续以应用权限执行命令。

## PoC

```python
# 漏洞写法示意：sid 来自 cookie，f-string 直接拼进 Lua
lua = f'return redis.call("get", "session:{sid}")'
redis_client.eval(lua, 0)
```

```text
# 注入：sid = <原值>".redis.call("set","session:attacker",<Lua 字符串表达式>).."
# 例（字符串用 string.char 逐字节构造，避免引号/转义问题）：
sid = x".redis.call("set","session:attacker",string.char(115)..string.char(121)..).."
```

## 变体与关联

- 关联：[[web-python-framework-flask-login-required-decorator-order-inert]]（同应用的 @login_required 装饰器顺序写错，管理接口未授权可达）。
- 相关但不同：[[binary-pwn-sandbox-escape-redis-lua-package-loadlib-cve-2022-0543]]（Redis Lua 沙箱逃逸拿到宿主执行，属另一个原语）；[[web-generic-auth-whitelist-endpoint-redis-session-key-injection-admin-rce]]（白名单接口代写 Redis 会话键）。
- 边界：Lua 脚本改用 KEYS/ARGV 传参即无注入；session id 若经严格 UUID 正则校验也注入不进。

## 检测与防御

- **禁用字符串拼接 Lua**：所有外部值通过 `KEYS[n]`/`ARGV[n]` 传参，绝不用 f-string/format 写脚本源码。
- 对 session id 做格式白名单（UUID）校验，不合法直接拒绝；Redis 开 ACL 限制 Lua 可执行的命令与键前缀。
- 不要把 debug 模式的 Flask 5000 端口直接暴露；「白名单 IP」不能当访问控制；源码包不应泄露。
- 检测：审计代码里 `eval(`/`register_script(` 附近的 f-string；请求 cookie 中出现 `"`、`)`、`redis.call`、`string.char` 等 Lua 片段。
