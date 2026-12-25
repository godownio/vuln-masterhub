---
id: web-generic-auth-ruoyi-role-authuser-selectall-missing-role-scope
title: RuoYi 角色授权接口 /system/role/authUser/selectAll 只校验 role:edit 权限点：roleId/userIds 客户端可控，可任意为用户批量赋角色
type: scenario
domain: web
path: web/generic/auth
technique: ruoyi-role-authuser-selectall-missing-role-scope
tags:
- java
- spring
- ruoyi
- shiro
- authorization
- vertical-privilege-escalation
- idor
- missing-authz
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V897
  verified_at: '2026-11-17T08:55:13+08:00'
  notes: 已对照 content.md 与 10 张图核对：图01 SysRoleController#selectAuthUserAll（@RequiresPermissions(system:role:edit)、@PostMapping(/authUser/selectAll)、roleId/userIds）；图02 insertAuthUsers 接口；图03 Burp POST /system/role/authUser/selectAll 携带有效 JSESSIONID、body roleId=100&userIds=102；图04 返回 操作成功/code 0。原文确称垂直越权并提交 CNVD，但未展示低权账户调用与提权后验证，卡内 confidence=medium 与边界说明恰当，未过度声称。核对中修正两处：①去掉原文与 RuoYi 均未体现的“角色层级概念”；②selectAll 仅批量加角色，撤权需 cancel 类接口，已改掉“移出/撤权”表述。无版本信息（原文未给 RuoYi 版本），未设 affected_versions。dedup 最高候选为 RuoYi dataScope SQLi、roleId 参数篡改、重复控制器 addRoles 等（均不同机制，related），dup-scan 无涉及 pair。skipped：上传白名单未绕过（未打通）、旧版任意文件下载已有 verified 卡 web-java-framework-ruoyi-download-resource-path-traversal 覆盖，理由成立。未验证点：未在低权账户环境实测提权。
url: /docs/web/generic/auth/web-generic-auth-ruoyi-role-authuser-selectall-missing-role-scope/
draft: false
kb_aliases:
- RuoYi 垂直越权
- SysRoleController selectAuthUserAll
- 角色授权越权
- authUser/selectAll
- roleId userIds 越权
- insertAuthUsers
---

## 一句话结论

RuoYi 的 `SysRoleController#selectAuthUserAll`（`POST /system/role/authUser/selectAll`）只以 `@RequiresPermissions("system:role:edit")` 做功能级权限校验，`roleId` 与 `userIds` 完全由客户端提交、未校验调用者是否可管理该角色/该用户（也无数据范围或角色层级校验），拥有角色编辑权限的账户即可把任意用户（包括自己）批量加入任意角色；原文用有效会话提交 `roleId=100&userIds=102` 直接返回“操作成功”，若该权限点被授予低权角色，即可借此把自己提升为高权限角色形成垂直越权。

## 原理

- **功能级校验 ≠ 对象级授权**：Spring MVC 的 `@PostMapping("/authUser/selectAll")` + Shiro `@RequiresPermissions("system:role:edit")` 只回答“这个账号有没有角色编辑功能权限”，不回答“这个账号能不能改这个 roleId / 这批 userIds”。服务端随后调用 `roleService.insertAuthUsers(roleId, userIds)`，直接把客户端给的角色-用户关联写库。
- **缺少范围校验的后果**：RuoYi 本身有数据范围（dataScope）等权限模型，但该接口未按调用者的可管理范围过滤 `roleId`/`userIds`。只要调用者持有 `system:role:edit`，无论其业务角色多低，都可以对任意角色和任意用户执行批量授权：把自己加入管理员角色、把他人加入高权角色，或批量修改他人角色。
- **权限点被复用/下发即越权**：`system:role:edit` 这类功能权限常被授予运维、审计、分级管理员等角色，其设计意图可能只是“管理普通业务角色”。接口不区分“可管理的角色集合”，导致这些账户能操作超出职责的角色（含超级管理员）。
- **请求形态**：授权页面先 `GET /system/role/authUser/selectUser/{roleId}` 展示用户列表，提交时把选中的 `userIds` 逗号拼接与 `roleId` 一并发给 `selectAll`；攻击者不需要页面，直接构造表单即可。
- **为什么隐蔽**：请求是合法的角色管理功能、带着有效会话与正确权限点，日志上看起来像管理员正常操作；越权发生在“操作范围”而非“接口访问控制”层面，常规 401/403 检测发现不了。

## 触发条件

- 攻击者持有可登录的账户，且其角色被授予 `system:role:edit`（或继承了该权限点的角色）；会话有效。
- 目标角色与用户 ID 可枚举/已知（角色列表、用户列表或前端接口返回；RuoYi ID 常为连续数字）。
- 接口按原样调用 `insertAuthUsers`，未在服务端校验调用者能否管理目标角色/用户（原文版本如此）。
- 未对角色变更做二次确认、审批或数据范围强制。

## 利用步骤

1. 以具备角色编辑权限的账户登录，获取有效 Cookie（原文为 JSESSIONID）。
2. 调用/观察角色授权页 `GET /system/role/authUser/selectUser/{roleId}`，获取目标角色 ID 与用户 ID（或直接枚举数字 ID）。
3. 构造批量授权请求，把自己（或目标用户）加入高权角色：
   `POST /system/role/authUser/selectAll`，body `roleId=<目标角色>&userIds=<用户ID列表>`。
4. 响应 `{"msg":"操作成功","code":0}` 即完成写入；重新登录/刷新会话确认获得目标角色权限。
5. 变体：修改其他用户的 userIds/roleId 进行批量赋权（撤权需使用同类的 cancel 接口，不在本接口能力内），影响他人权限；也可将同伙账户加入管理角色。
6. 验证后按需用后台撤权接口撤销，减少痕迹。

## PoC

```http
POST /system/role/authUser/selectAll HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Cookie: JSESSIONID=<有效会话>

roleId=100&userIds=102
```

```json
{"msg":"操作成功","code":0}
```

说明：原文为代码审计后的本地复现，未展示低权账户调用链；`roleId`/`userIds` 取自角色授权页（示例 100/102）。实际利用时把 userIds 换成攻击者控制的账户 ID，roleId 换成高权限角色。

## 变体与关联

- 与 [[web-generic-auth-admin-users-role-grant-missing-role-check]] 对比：该卡是 PHP 后台路由只校验登录、权限分配页完全无角色校验；本卡是 Java/Shiro 有功能权限点但缺对象级/数据范围校验，触发条件与请求形态不同。
- 与 [[web-generic-auth-duplicate-controller-addroles-vertical-escalation]] 对比：该卡是重复/遗留控制器漏加鉴权；本卡是同一接口内部的授权范围缺失，不是重复端点问题。
- 关联：功能级权限缺失见 [[web-generic-auth-missing-function-level-role-check]]；RuoYi 其他问题见 [[pentest-initial-access-ruoyi-default-weak-credentials]]、[[web-generic-sqli-ruoyi-datascope-params-admin-bypass]]、[[web-java-expression-spel-ruoyi-thymeleaf-fragment-ssti]]。
- 边界：若部署版本在 `insertAuthUsers` 前增加了角色层级/数据范围校验、或 `system:role:edit` 只授予超级管理员，则同一请求不构成越权；原文未展示低权账户调用，故 confidence 标 medium。

## 检测与防御

- 防御：在服务端对 `roleId` 做“当前用户可管理角色”校验、对 `userIds` 做数据范围/组织归属校验；禁止通过功能权限点直接操作超出职责的角色；超级管理员角色单独保护，禁止经通用授权接口分配。
- 防御：最小化授予 `system:role:edit`；对角色变更引入审批/二次确认与操作审计。
- 检测：审计角色-用户关联表的批量变更，关注同一会话短时间内把多个用户加入高权角色、或调用者自身被加入管理员角色；对比调用者角色范围与目标 roleId 的越界情况；接口响应 code=0 的授权请求与操作者权限不匹配时告警。
- 检测：Web 日志中 `/system/role/authUser/selectAll` 的 `roleId`/`userIds` 参数异常（大量 ID、包含调用者自身、目标为管理员角色）。
