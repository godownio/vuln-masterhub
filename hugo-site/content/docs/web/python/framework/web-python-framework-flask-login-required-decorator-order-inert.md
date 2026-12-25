---
id: web-python-framework-flask-login-required-decorator-order-inert
title: Flask 装饰器顺序写错致鉴权失效：@login_required 写在 @app.route 之上时，路由表注册的仍是未包装的原视图函数，未登录可直接访问
type: scenario
domain: web
path: web/python/framework
technique: flask-decorator-order-login-required-ineffective
tags:
- python
- flask
- decorator
- authentication-bypass
- source-audit
- misconfiguration
- web
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1449
  verified_at: '2026-12-21T02:14:01+08:00'
  notes: 已对照原文第一道 Web 题文字（源码泄露→whitelist 外网 IP→5000 debug→审计 app.debug）与图 01-03 核对：原文明确 login_required 写在 route 上面导致没有作用、可未授权访问和操作；卡片对装饰器自下而上执行、route 先登记原函数、login_required 包装未进 url_map 的解释与 Flask 机制一致；卡内占位脱敏；原文未给 Flask 版本；dedup 除自身外全 new（Flask memshell/route registration 0.84-0.87 等），dedup_review 成立；未本地复现。
url: /docs/web/python/framework/web-python-framework-flask-login-required-decorator-order-inert/
draft: false
kb_aliases:
- '@login_required 写在 @app.route 上面'
- 装饰器顺序 鉴权失效
- Flask 路由未受保护
- decorator order auth bypass
- login_required 无效
---

## 一句话结论

Flask 中 `@app.route(...)` 负责把**当时拿到的函数对象**登记进 URL 映射；若把 `@login_required` 写在 `@app.route` 上面（装饰器自下而上执行），`app.route` 先注册了原始视图函数，之后 `login_required` 返回的包装函数从未被注册——所有请求都直接执行无鉴权的原函数，源码里「明明有 @login_required」却形同虚设，可未登录访问管理接口。

## 原理

- **装饰器顺序**：Python 中多个装饰器自下而上应用。标准正确写法是 `@app.route` 在最外层（最上面）、鉴权装饰器在下面：

  ```python
  @app.route('/admin/x', methods=['POST'])
  @login_required
  def x(): ...
  ```

- **写反时发生什么**：

  ```python
  @login_required
  @app.route('/admin/x', methods=['POST'])
  def x(): ...
  ```

  执行顺序：`app.route(...)(x)` 先把**原始函数 x** 的引用加入 `app.url_map`（endpoint 指向 x），并返回 x 本身；随后 `login_required(x)` 返回包装函数 g，但 g 只被绑定到模块名 x，从未进入 URL 映射。
- **为什么失效**：Flask 的分发按 `url_map` 里登记的 endpoint→函数引用查表执行，登记的是原函数 x；请求到达时根本不会调用包装函数 g，`login_required` 的检查逻辑不执行。写 Authorizaton 类装饰器（权限、CSRF、限流、缓存）放在 route 上方的场景同理。
- **为什么不易发现**：源码里 `@login_required` 字样确实存在，人工扫读容易误判为已保护；只有注意相邻装饰器的上下顺序才能发现。
- **验证思路**：未登录直接访问该路由——若返回 200（正常业务响应）而不是 302 跳登录/401，即说明保护未生效；也可在本地打印 `app.url_map` 对应 endpoint 的 view function 是否等于包装后的函数。

## 触发条件

- Flask 应用（或其他按「装饰器注册时取当前函数对象」的框架）的视图同时使用路由装饰器和鉴权装饰器，且鉴权装饰器写在 `@app.route` 之上。
- 该视图存在敏感功能（管理操作、读写会话/配置等）。
- 攻击者能拿到源码（如源码泄露）或能直接探测端点行为。

## 利用步骤

1. 拿到源码（本例为 `www.zip` 一类源码泄露包）：搜索 `@login_required`，检查它与 `@app.route` 的上下顺序，标出写反的路由。
2. 源码里往往还有其他线索可组合：例如白名单配置中出现一个「外网 IP」，可直接访问该 IP 的后端端口（如 Flask 默认 5000，绕过前置 nginx），还可能开着 debug 模式。
3. 不带任何登录状态直接请求写反鉴权的路由（如 `POST /admin/system/refresh_session/`）。
4. 依据该路由功能做未授权操作；若该路由本身还调用了不安全的 Redis Lua/文件操作等（见关联卡），可进一步扩大。
5. 修复验证：把 `@app.route` 挪到最上面后，未登录请求应被 302/401 拦截。

## PoC

```python
# 有效（route 在外层）
@app.route('/admin/system/refresh_session/', methods=['POST'])
@login_required
def refresh_session(): ...

# 无效（login_required 在 route 之上）：url_map 里登记的是未包装的原函数
@login_required
@app.route('/admin/system/refresh_session/', methods=['POST'])
def refresh_session(): ...
```

```http
# 未登录直接访问写反的路由
POST /admin/system/refresh_session/ HTTP/1.1
Host: target:5000
Content-Length: 0
```

## 变体与关联

- 同文另一卡：[[web-python-framework-redis-lua-fstring-session-cookie-injection]]（写反鉴权的管理路由内调用的 Redis Lua 注入）。
- 同类防御写法问题：鉴权逻辑写成 `@before_request` 钩子则不受装饰器顺序影响；FastAPI 的 `Depends`、Django 的装饰器顺序也有类似「包错一层」问题。
- 边界：若应用在 `before_request` 里另有统一鉴权，或路由经蓝图统一加装饰器，则该写反不造成未授权。

## 检测与防御

- 代码规范：路由装饰器永远放最外层；加 lint/自定义 AST 检查拦截「`@login_required`（或其它鉴权装饰器）在 `@app.route` 之上」。
- 用 `@app.before_request` 或蓝图级别的统一鉴权兜底；每个敏感路由加未认证自动化测试（期望 302/401）。
- 上线前清理 debug 模式与源码压缩包；不要把「白名单 IP」当访问控制。
