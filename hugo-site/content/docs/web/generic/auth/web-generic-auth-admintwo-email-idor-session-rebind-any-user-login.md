---
id: web-generic-auth-admintwo-email-idor-session-rebind-any-user-login
title: admintwo 用户中心三段链：/user/home 未授权按 id 遍历拿 email → /user/updateSet 以 email 为键水平越权修改 → 更新后按 email 重查覆盖 session 实现任意用户登录
type: scenario
domain: web
path: web/generic/auth
technique: email-keyed-idor-session-rebind-account-takeover
tags:
- java
- code-audit
- idor
- auth
- session
- struts2
- account-takeover
- email
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1026
  verified_at: '2026-12-10T05:03:17+08:00'
  notes: 已对照原文核对：home() 无 session 校验按 id 返回用户(email caigosec@163.com)（img/08/09）、updateUserSetByEmail SQL 以 email 为 WHERE 条件（img/12）、updateSet 请求返回 true 且库中 admin@163.com 被改（img/14/15）、更新后 getUserByEmail+setAttribute 重绑 session 与原文代码一致。dedup_review 成立：与 newbeemall-updateuserinfo-userid-session-idor 仅同“可控身份键更新+session覆盖”模式，本卡身份键为 email 且串联未授权 /user/home 遍历取 email，链与环境不同，保留并列。已修正触发条件一处外推：原文 updateSet 演示请求携带 JSESSIONID，删去“可未登录访问 updateSet”的表述。未验证点：未本地复跑环境。
url: /docs/web/generic/auth/web-generic-auth-admintwo-email-idor-session-rebind-any-user-login/
draft: false
kb_aliases:
- admintwo 代码审计
- email 作为身份主键越权
- updateSet 任意用户登录
- 更新后 session 覆盖身份
- 未授权用户信息遍历
---

## 一句话结论

admintwo（Struts2 + Spring + Spring JDBC）的用户中心把 email 当作身份主键：`/user/home` 不校验会话、按请求里的 `id` 直接返回任意用户资料（可遍历拿到 email）；`/user/updateSet` 以请求中的 email 为条件更新用户资料且不核对 session 身份，更新成功后还会用该 email 重新查询用户并 `session.setAttribute("user", user)`——攻击者先遍历拿 email、再越权提交修改，自己的会话即被服务端切换成目标邮箱用户，实现任意用户登录（账户接管）。

## 原理

- **登录逻辑**：`login()` 用 `userService.getUserByEmail(email)` 取用户、`user.getPassword().equals(ToolsUtils.MD5(pass))` 校验后，把整个 User 对象放进 session（`request.getSession().setAttribute("user", user)`）。后续功能全部以 session 中的 user 作为身份，但 email 同时也是各接口的业务主键。
- **未授权信息遍历**：`/user/home` 功能点按前端传入的 `id` 查询并返回用户信息，既没有要求登录（不检测 session），也没有校验查询 id 与 session 用户是否一致，因此可 `id=1..N` 批量遍历，泄露所有用户的 email 与资料——email 正是后续越权所需的身份键。
- **水平越权修改**：`/user/updateSet` 调用 `userService.updateUserSetByEmail(user)`，以请求里的 email 为 WHERE 条件更新用户资料；代码没有比较 `session.user.email` 与传入 email，攻击者可修改任意 email 用户的资料。
- **任意用户登录的关键副作用**：更新成功后控制器执行 `user = userService.getUserByEmail(user.getEmail()); request.getSession().setAttribute("user", user);`——把“被修改的 email 用户”重新查出并写进当前会话。攻击者提交受害者 email 后，服务端亲手把会话身份切换为受害者，无需密码即可接管账号。
- **为什么成立**：整条链缺少“当前会话身份 == 操作目标”的一致性校验；身份键完全由请求控制；更新接口还带有隐式的重新登录语义。三段任意两步组合都能造成实质危害（信息泄露 / 资料篡改 / 账户接管）。

## 触发条件

- 目标为 admintwo 类以 email 为业务主键的 Java Web 应用（Struts2 仅作转发、Spring JDBC 持久层），未修复上述接口。
- `/user/home` 可未登录直接访问（代码不检测 session）；`/user/updateSet` 未校验请求 email 与 session 用户一致，任意登录态均可发起（原文演示请求携带 JSESSIONID 仍越权成功）。
- 能通过遍历/其它泄露面获得目标 email。

## 利用步骤

1. 未登录直接 `POST /user/home`，以 `id=1..N` 遍历，收集用户 email 与资料。
2. （可选）先登录任意账号——原文演示 updateSet 请求携带 JSESSIONID，仍可越权修改任意 email 用户。
3. `POST /user/updateSet`，body 中把 email 设为受害者地址，并携带要修改的字段（如用户名/密码相关字段）；接口返回 true。
4. 服务端按该 email 重查用户并覆盖当前 session，此后的请求（个人中心、改资料等）即代表受害者身份。
5. 验证接管：访问仅本人可见的页面或再次调用 updateSet 修改昵称，观察数据库/回显变化。

## PoC

```http
POST /admintwo_master_war_exploded/user/home HTTP/1.1
Host: target:8080
Content-Type: application/x-www-form-urlencoded; charset=UTF-8
X-Requested-With: XMLHttpRequest

id=201
```

```http
POST /admintwo_master_war_exploded/user/updateSet HTTP/1.1
Host: target:8080
Content-Type: application/x-www-form-urlencoded; charset=UTF-8

email=<victim@example.com>&...（修改字段）
```

```java
// 服务端更新后的会话重绑逻辑
boolean flag = userService.updateUserSetByEmail(user);
if (flag) {
    user = userService.getUserByEmail(user.getEmail());
    request.getSession().setAttribute("user", user);   // 会话身份变成请求 email 对应用户
}
```

说明：接口路径与参数按原文抓包还原；更新字段以项目实际表单为准（未逐字段复现）。

## 变体与关联

- 同模式不同身份键：[[web-generic-auth-newbeemall-updateuserinfo-userid-session-idor]]（updateUserInfo 用请求体 userId 重查并覆盖 session）、[[web-generic-auth-newbeemall-updateinfo-userid-idor]]（仅越权修改）。
- session 预填/直接覆盖类：[[web-generic-auth-session-attribute-prefill-public-endpoint-bypass]]、[[web-generic-auth-beescms-extract-post-session-overwrite]]。
- 以 username/cookie 伪造身份的变体：[[web-generic-auth-xiaozhi-cookie-username-impersonation]]。
- 本文另有存储型 XSS（分享源码标题未过滤）与全站缺 CSRF Token 的示例，属通用问题、未单独建卡。
- 边界：若修复为“更新前校验 session.email == 请求 email”或更新后不再重绑 session，链即中断；email 不可枚举时需先找其它泄露面。

## 检测与防御

- **代码审计检测**：检索 `updateXxxByEmail`/`selectXxxByEmail` 等以 email 为条件的方法及其 Controller 调用，确认是否有 `session.user.email` 一致性校验；检索更新成功后 `getUserByEmail(...)+setAttribute("user",...)` 的重绑模式；检索按 id 查询用户资料的接口是否要求登录。
- **运行时检测**：同一会话短时间内遍历 `/user/home` 大量 id；随后对非本人 email 调用 updateSet 并继续访问个人中心（身份突变）。
- **防御**：所有按标识查询/修改用户资料的接口强制登录并校验 `session 用户 == 目标对象`；身份键改用不可枚举的内部 id 且服务端从 session 取；更新接口禁止隐含“重新登录/重绑 session”副作用；敏感字段修改要求二次认证；对用户资料接口做速率限制与越权行为告警。
