---
id: web-generic-auth-role-identifier-param-tamper-admin-backend
title: 客户端角色标识参数篡改：把 menuRole/roleNo/userId 换成管理员角色值直接进入后台
type: scenario
domain: web
path: web/generic/auth
technique: client-role-identifier-parameter-tamper-admin
tags:
- web
- auth
- authorization
- parameter-tampering
- role
- broken-access-control
- vertical-privilege-escalation
- business-logic
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V943
  verified_at: '2026-11-18T02:07:23+08:00'
  notes: 已对照原文与图01-03、06-07核对：学生看板（SYS004）→篡改角色值→管理员后台（高校学生行为采集与分析系统）与厂家修复说明（增加菜单控制+角色标识参数身份关系校验，getIndexData SYS004→SYS001 302）一致；管理员角色值 SYS001/SO1 与文中一致；原始篡改请求未截图，PoC 已标示意/medium。dedup_review 成立：与 roleId/roleIds 建号卡、admin 布尔卡、登录响应 USERTYPE 卡均为不同 sink。未验证点：未复跑；原文未声明系统/版本，未设 versions；frontmatter 无 sources。
url: /docs/web/generic/auth/web-generic-auth-role-identifier-param-tamper-admin-backend/
draft: false
kb_aliases:
- roleNo 参数越权
- menuRole 管理员
- SYS001 角色篡改
- 登录参数改管理员角色
- 身份菜单参数可控
- 角色编码垂直越权
---

## 一句话结论

登录后加载身份菜单/首页数据的接口把角色标识（`menuRole`、`roleNo`）和 `userId` 作为客户端参数传给服务端，服务端直接按这些参数决定“以什么身份加载菜单和授权”；普通学生账号把自己的角色值（如 `SYS004`）改成管理员角色值（`SYS001`/`SO1`）重放，就能以管理员权限进入后台。

## 原理

- **角色由客户端声明**：服务端没有把角色与登录会话/JWT 绑定，而是在请求处理时读取 `menuRole`、`roleNo`、`userId` 等参数来决定返回哪个身份的菜单、以哪级权限查数据。参数可控即身份可控。
- **正常角色值可从接口获得**：系统的用户信息/授权查询接口会返回当前登录用户的角色标识（原文正常学生为 `SYS004`），攻击者据此知道参数格式与取值样例；管理员角色值（原文为 `SO1`、`SYS001`）可通过社工、历史文档或响应泄露获得。
- **为什么能进后台**：后台首页与菜单的授权判断就是基于这些参数的，改成管理员值后服务端按管理员角色渲染菜单与功能入口，形成垂直越权；前端界面只是结果的展示。
- **修复不彻底会留后门**：厂商第一次修复只给管理员加了 JWT 校验，角色/身份参数仍在客户端，后续仍可通过该参数族绕过（见关联的身份关系校验空值绕过）。

## 触发条件

- 登录或后台首页接口（如 getIndexData 一类）接受 `roleNo`/`menuRole`/`userId` 等身份参数，并直接用于菜单/授权决策。
- 攻击者持有任意普通账号，并能获得或猜到管理员角色标识。
- 管理后台入口与普通前端共用同一套身份参数。

## 利用步骤

1. 用普通学生账号正常登录，抓取登录后加载首页/菜单的请求，以及返回用户信息的接口；从响应中确认自己的角色标识（原文 `SYS004`）和参数名（`menuRole`、`roleNo`、`cal`、`rm` 等）。
2. 通过社工或其他信息源拿到管理员角色值（原文 `SO1`、`SYS001`）。
3. 把请求中的 `roleNo`/`menuRole`（必要时连同 `userId`）替换为管理员值，其余参数保持原样，重放请求。
4. 响应返回管理员菜单/后台页面，逐项访问系统设置、权限管理等功能确认权限。

## PoC

```http
# 普通学生请求（示意）
POST /<app>/studentEnd/teacherDataAuth?cal=381&rm=SYS004 HTTP/1.1
Host: <target>
Authorization: <普通学生 JWT>

# 将角色标识换成管理员值后重放（参数名与取值以目标为准）
POST /<app>/account/getIndexData?userId=<管理员id>&menuRole=SYS001&roleNo=SYS001&cal=381&rm=SYS001 HTTP/1.1
Host: <target>
Authorization: <普通学生 JWT>
```

原文中具体请求参数被大量脱敏，以上为按文中角色值（`SYS004` → `SYS001`/`SO1`）重放的形态；作者据此成功进入管理员后台并截图确认。

## 变体与关联

- 与“admin 标志位客户端可控”卡（admin=1 参数/Cookie/Session）同类，但本卡是业务角色编码/菜单标识，常见于教育、政务多角色系统。
- 厂商修复后增加了登录者身份关系校验，但存在“校验参数置空即跳过”的绕过（见身份关系校验空值绕过卡）。
- 同类入口：身份切换、多租户切换、角色下拉、菜单权限查询、首页工作台接口。

## 检测与防御

- 服务端从会话/服务端签发的 JWT 中获取登录者与角色，禁止用请求参数声明身份或角色；菜单权限仅用于展示，接口必须逐个做服务端鉴权。
- 移除对外暴露的 userId/roleNo 等身份参数（厂家最终修复即改为从 Authorization 获取登录者 id）。
- 对角色变更、菜单加载接口做越权测试并纳入回归；记录并告警同一账号访问超出自身角色的菜单/接口。
