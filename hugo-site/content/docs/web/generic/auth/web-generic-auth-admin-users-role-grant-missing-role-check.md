---
id: web-generic-auth-admin-users-role-grant-missing-role-check
title: 后台仅校验登录不校验角色：低权账号直接访问 /admin/users/ 列表与赋权页，把自己提为管理员
type: scenario
domain: web
path: web/generic/auth
technique: admin-route-login-only-role-grant-escalation
tags:
- web
- auth
- authorization
- bfla
- privilege-escalation
- admin-panel
- php
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V888
  verified_at: '2026-11-17T03:50:08+08:00'
  notes: 已对照原文与图片核对：img/06 为 /admin/users/ 用户列表页、img/07 为 /admin/users/index.php?section 的用户-权限复选框页，均在低权账号会话阶段访问；原文称“然后可以对用户名进行赋权”。未验证点：截图大量厚码，无法看到提交参数/保存成功提示，赋权后提为管理员的具体请求未展示（卡内已注明按目标表单字段构造，confidence medium）。
url: /docs/web/generic/auth/web-generic-auth-admin-users-role-grant-missing-role-check/
draft: false
kb_aliases:
- 后台路由越权
- 低权访问 admin/users
- 赋权页提权
- BFLA 后台功能越权
- 登录不校验角色
---

## 一句话结论

后台 URL 路由“简洁明了”且只校验是否登录、不校验角色：用 SQL 注入拿到的低权限账号登录后，直接访问 `/admin/users/` 即可读取全量用户列表，再打开 `/admin/users/index.php?...` 的权限分配页为自己（或其他低权账号）勾选管理员权限并保存，完成水平/垂直越权提权。

## 原理

- 后台功能通常以目录/路由区分权限（`/admin/news/`、`/admin/users/`），但不少实现只在入口判断“已登录”（session 存在），具体页面/接口不再校验当前账号角色。
- 攻击者只需一个任意低权账号（案例来自 SQL 注入拖库后破解的普通用户口令），即可沿后台导航或直接猜解/遍历路由访问管理员专属页面：
  - `GET /admin/users/` 返回用户列表（用户名、登录信息等），造成用户枚举与信息泄露；
  - `GET /admin/users/index.php?section=...` 是权限分配界面，列出用户与权限复选框；
  - 提交该表单即把目标账号权限改为管理员——服务端未校验“只有管理员能赋权”。
- 提权后可访问更高权限功能（案例中继续在编辑器上传点 getshell），把“低权账号”升级为完整后台控制。
- 根因：认证（Authentication）与授权（Authorization）分离不彻底，功能级访问控制缺失（BFLA），且后台路由可预测/可枚举。

## 触发条件

- 存在任意低权账号（注册、弱口令、SQL 注入拖库破解等途径获得）。
- 后台管理页面/接口只校验登录态、不校验角色或权限点。
- 权限分配接口接受客户端提交的用户与角色参数，且同样缺少角色校验。

## 利用步骤

1. 低权账号登录后台，观察 URL 结构（如 `/admin/news/`、`/admin/users/`），记录目录规律。
2. 直接访问管理员专属路由 `GET /admin/users/`：若返回用户列表页面，说明只校验了登录。
3. 打开权限分配页（案例 `/admin/users/index.php?section=...`），页面以复选框列出各用户权限。
4. 勾选自己账号的管理员/全部权限并提交（或按表单字段直接构造请求），观察提示保存成功。
5. 重新登录/刷新后确认菜单与功能解锁，再用高权功能继续测试（如上传、模板编辑）。

## PoC

```http
GET /admin/users/ HTTP/1.1
Host: target
Cookie: <低权账号会话>

HTTP/1.1 200 OK
# 返回全量用户列表（用户名/登录信息），未要求管理员角色

GET /admin/users/index.php?section=<权限分组> HTTP/1.1
Host: target
Cookie: <低权账号会话>

# 返回用户-权限复选框表单；提交保存后低权账号获得管理员权限
```

```text
案例仅展示越权访问的用户列表页与赋权页截图（站点信息厚码）；
具体提交参数/接口字段未公开，复现时按目标表单字段构造。
```

## 变体与关联

- 变体：后台接口只在前端隐藏菜单，直接请求 API/路由即可访问；权限点校验仅在前端路由守卫时同样成立。
- 变体：赋权接口若接受 `roleId`/`isAdmin` 等参数，可直接改包提交，无需打开页面。
- 关联：[[web-generic-auth-inxedu-sysuser-userlist-missing-role-check]]——普通用户会话读取后台用户列表（同类只校验登录不校验角色）。
- 关联：[[web-generic-sqli-versioned-comment-newline-tamper-waf-bypass]]——本链中低权账号来自 SQL 注入拖库后的口令破解。
- 关联：[[web-generic-file-upload-editor-image-dir-param-traversal-upload]]——提权后利用后台编辑器上传 getshell。
- 边界：服务端按权限点做统一拦截（中间件/注解）且赋权接口二次校验角色时失效。

## 检测与防御

- 认证与授权分离：所有后台路由/接口按角色/权限点做服务端校验（统一中间件或注解），默认拒绝；赋权操作要求管理员且做二次确认与审计。
- 后台路径不依赖“隐蔽性”，菜单隐藏不能作为安全边界；低权账号的会话不应能访问管理接口。
- 检测：同一低权账号会话访问多个 admin 路由；短时间内出现权限变更操作；赋权接口调用者角色与目标权限不匹配。
