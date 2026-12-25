---
id: web-generic-auth-perfreeblog-user-update-idor-avatar-xss
title: PerfreeBlog /admin/user/update 按请求体 id 更新任意用户资料（含管理员），avatar 未转义在后台用户管理触发存储型 XSS
type: scenario
domain: web
path: web/generic/auth
technique: user-update-client-id-idor-avatar-stored-xss
tags:
- web
- idor
- horizontal-privilege-escalation
- vertical-privilege-escalation
- stored-xss
- java
- spring
- perfreeblog
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1063
  verified_at: '2026-12-11T04:36:06+08:00'
  notes: 已对照原文与图04-06核对：POST /admin/user/update 按请求体 id 更新任意用户，图05实为 id=1 admin 记录被改写（原文文字块 id=2 与截图不一致，卡以截图为准），account不可改；avatar 注入script在后台用户管理页弹窗。password/role提权未验证，卡已标理论。
url: /docs/web/generic/auth/web-generic-auth-perfreeblog-user-update-idor-avatar-xss/
draft: false
kb_aliases:
- PerfreeBlog 用户更新越权
- user/update id 越权
- 头像字段存储型 XSS
- 低权改管理员资料
---

## 一句话结论

PerfreeBlog 的 `POST /admin/user/update` 只要求任一注册角色，更新对象完全由请求体 JSON 的 `id` 决定，不校验该 id 是否为当前登录用户；普通注册用户可改写任意用户（包括管理员）的昵称、邮箱、网站、头像等除 account 外的字段。头像字段被原样存入并在管理员打开“用户管理”列表时未转义渲染，攻击者把 `123'><script>alert(1);</script>'` 写入管理员头像即可在管理员上下文触发存储型 XSS。

## 原理

- 控制器 `@PostMapping("/user/update") @RequiresRoles({ADMIN, EDITOR, CONTRIBUTE, USER}, logical=OR)` 接收 `@RequestBody @Valid User user`，直接 `userService.update(user)`；`user.id` 来自客户端，无 session 归属比较。
- Service 按主键更新：请求里带哪个 `id` 就更新哪个用户；`account` 虽不被修改，但 userName、email、website、avatar 等都可被覆盖，攻击者可选定管理员 id。
- 后台“用户管理”列表把各用户头像字段直接拼进 HTML（payload 以 `123'><script>...` 形式闭合标签）而未做 HTML 编码，管理员打开列表即执行脚本。
- 低权写入 + 高权渲染：普通注册用户即可投递，触发者是查看用户列表的管理员；如果只改自己头像同样会进入列表，但改管理员记录还能顺带篡改其资料。
- 理论上升级：若 update 接受 password/role 等未在界面展示的字段（@RequestBody 整体绑定），存在直接改密/提权的风险；文章未验证。

## 触发条件

- 目标为 PerfreeBlog，`/admin/user/update` 对任一注册角色开放（USER 即可）。
- 请求体 JSON 可携带任意 `id` 且服务端按该 id 更新。
- 后台用户管理列表对 avatar 等字段未做 HTML 编码，管理员会访问该列表。

## 利用步骤

1. 注册普通账号并登录，抓取用户中心保存资料的 `POST /admin/user/update` 请求。
2. 把 body 中 `id` 改为管理员 id（如 1），保持 account 为管理员账号，avatar 填 `123'><script>alert(1);</script>'`，其余字段任意。
3. 响应 `{"code":200,"msg":"更新成功"}`，管理员记录已被改写。
4. 管理员打开后台“用户管理”页，列表渲染 admin 头像时脚本执行弹窗，验证存储型 XSS。

## PoC

```http
POST /admin/user/update HTTP/1.1
Host: 127.0.0.1:8080
Cookie: JSESSIONID=<普通用户会话>
Content-Type: application/json

{"id":"1","userName":"admin12312","account":"admin","email":"admin123@qq.com","website":"","avatar":"123'><script>alert(1);</script>'","file":""}
```

```text
响应 {"code":200,"msg":"更新成功","data":null}
管理员访问 /admin 用户管理页时弹窗 1。
```

## 变体与关联

- 变体：avatar 换成 `<img src=x onerror=...>` 等事件属性；若 update 绑定包含 password/roleId，可进一步尝试改密/提权（需另测）。
- 关联：资料更新接口按客户端 id 越权改邮箱→找回密码接管；IceCMS ChangeUser userId 越权；Spring RBAC 后台用户姓名存储型 XSS（低权写入管理员列表触发，同类不同字段）。

## 检测与防御

- 检测：user/update 请求体 id 与会话用户不一致；管理员资料被低权账号修改；用户管理列表出现 `<script`/`onerror` 等特征。
- 防御：更新接口只允许改当前登录用户（服务端从会话取 id），管理员操作用户时校验角色；请求体字段白名单，禁止绑定 id/role/password；avatar 等字段输出时 HTML 编码，或服务端校验为合法 URL。
