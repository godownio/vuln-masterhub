---
id: web-python-framework-flask-secret-key-nonget-branch-session-cookie-leak
title: Flask SECRET_KEY 被写入客户端会话：HEAD 触发 `method != "GET"` 分支后，从 cookie 直接读出密钥并伪造 admin
type: scenario
domain: web
path: web/python/framework
technique: flask-secret-key-nonget-branch-session-cookie-leak
tags:
- flask
- python
- session
- secret-key
- head-method
- logic-flaw
- auth-bypass
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-12'
updated: '2026-12-13'
verification:
  verified_by: V1100
  verified_at: '2026-12-13T01:30:11+08:00'
  notes: 已对照原文HEAD分支节与4-5号图核对，路由仅GET时HEAD满足request.method!=GET进入写SECRET_KEY分支、cookie明文可解并重签admin会话一致
url: /docs/web/python/framework/web-python-framework-flask-secret-key-nonget-branch-session-cookie-leak/
draft: false
kb_aliases:
- HEAD 请求泄露 SECRET_KEY
- method != GET 逻辑缺陷
- Flask session 存密钥
- 客户端会话读密钥
- 非 GET 方法触发敏感分支
---

## 一句话结论

当 Flask 代码用 `if request.method != "GET": session["key"] = SECRET_KEY` 这类“取反判空”的逻辑决定是否把签名密钥写进会话时，HEAD 请求同样满足 `!= "GET"`，会执行该分支并返回携带密钥的 `Set-Cookie`；Flask 默认客户端会话只签名不加密（base64 JSON 明文可读），攻击者从 cookie 中直接解出 `SECRET_KEY`，再用它重签 `admin=True` 的会话完成身份伪造。

## 原理

- **方法判断写反**：开发者想表达“不是 GET 就不允许（或就不设置）”，写成了 `!= "GET"`；HEAD 不是 GET，于是进入敏感分支。除 HEAD 外，OPTIONS/PUT 等只要路由接受/未显式拒绝，也可能触发同类分支。
- **客户端会话是明文**：Flask 默认 session 是 itsdangerous 签名后的 cookie，内容为 base64 编码的 JSON；签名只保证完整性，不提供机密性。`session["key"]=SECRET_KEY` 等于把密钥交给客户端。
- **签名密钥即权限**：拿到 SECRET_KEY 后可以任意修改 session（用户名、admin 布尔值等）并重新签名，服务端校验通过后按高权限身份处理请求。
- **链式影响**：伪造 admin 后可能进入源码渲染页（`render_template_string(open(__file__).read())` 一类）、读取配置或触发后续 SSRF/文件读取；密钥本身也可用于签名其他 itsdangerous 令牌。
- **前提**：路由对 HEAD 不做额外拒绝（Flask 通常自动支持 HEAD），且分支逻辑确实把密钥写入 session。

## 触发条件

- 应用中存在 `request.method != "GET"`（或类似的取反判断）时执行敏感操作（写密钥、写配置、开调试）的代码；
- 该操作把 SECRET_KEY 写入客户端 session（或其他随响应返回的 cookie/头/页面）；
- 攻击者可向该路由发送 HEAD 请求并获得响应头（`Set-Cookie`）；
- 服务端 session 使用默认客户端存储或密钥未额外加密。

## 利用步骤

1. 阅读源码/路由，找到 `if request.method != "GET": session["key"]=SECRET_KEY` 之类的分支。
2. 向该路由发送 HEAD 请求（如 `curl -I`），观察响应 `Set-Cookie` 中是否出现新的会话值。
3. 用该 cookie 解 base64/获取 flask_session_manager decode 等工具解析会话，读出 `key` 字段即 SECRET_KEY。
4. 用该密钥重新签发会话（例如把 `admin` 改为 `True`、用户名改为目标管理员），携带新 cookie 访问受保护页面。
5. 按后续页面能力继续读取源码/文件或获取 flag。

## PoC

```bash
# 1) HEAD 触发敏感分支，拿到含 key 的会话 cookie
curl -I 'http://target/getkey'
# Set-Cookie: session=eyJ...（base64 明文 + 签名）

# 2) 解出 SECRET_KEY（值形如 uuid 字符串）
python flask_session_manager.py decode -c '<session_cookie>' -s '<unknown?>'
# 无法验签时可直接 base64 解码 payload 段查看 key 字段

# 3) 重签 admin 会话
python flask_session_manager.py encode -s '<leaked_SECRET_KEY>' \
  -t "{'admin': True, 'username': 'admin'}"
```

原文截图中通过 HEAD 请求拿到 session 后解码得到 `key`（uuid 形式），随后 encode 出 `admin: True` 的会话。PoC 未在本机执行。

## 变体与关联

- **同类取反判断**：`if method != "POST"` 时执行安全敏感逻辑；HEAD 在多数框架中会被路由自动接受，是最容易满足“非 GET/非 POST”的方法。OPTIONS/TRACE/PUT 亦可尝试。
- **密钥的其他客户端泄露**：页面源码、调试输出、JWT/Signed Cookie 中直接存放密钥；见 [[web-python-framework-flask-session-weak-secret-bruteforce-forge-enum]]（弱口令）、[[web-python-framework-flask-proc-self-mem-secret-key-scan]]（内存扫描）、[[web-python-framework-flask-secret-key-getnode-prng-predict]]（PRNG 预测）。
- **会话模型**：服务端 session 可避免该类泄露；客户端 session 中不应存放任何密钥或权限开关。
- **关联**：[[web-python-ssti-jinja2-adjacent-literal-flask-session-forge]]（拿到密钥后的伪造与 SSTI 链）。

## 检测与防御

- **代码修复**：方法判断改为精确白名单（`if request.method == "POST"`）；敏感分支不依赖“不相等”判断；密钥绝不写入 session。
- **会话安全**：使用服务端会话；SECRET_KEY 通过环境变量/密钥管理服务注入并定期轮换；cookie 设置 HttpOnly/Secure/SameSite。
- **监控**：告警对非 GET/HEAD 的敏感路由访问；响应 cookie 中出现异常长度或包含密钥形态字符串（UUID/高熵串）；大量重签的 session 使用同一密钥。
