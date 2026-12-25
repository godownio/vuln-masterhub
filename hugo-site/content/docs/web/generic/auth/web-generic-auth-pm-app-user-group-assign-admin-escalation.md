---
id: web-generic-auth-pm-app-user-group-assign-admin-escalation
title: 某 PHP 项目管理应用权限控制逻辑漏洞：较低权限的「高层管理」用户组拥有用户管理权限，创建/编辑用户时 group/groups 参数被直接写入用户组关联表，可把用户组改成管理员组（group_id=1）实现垂直提权
type: scenario
domain: web
path: web/generic/auth
technique: pm-app-user-group-assign-admin-escalation
tags:
- web
- authz
- authorization
- privilege-escalation
- vertical-privilege-escalation
- rbac
- user-group
- logic-flaw
- php
cve: []
affected_versions: <= 9.1.2
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1523
  verified_at: '2026-12-22T10:21:25+08:00'
  notes: 已对照原文核对：checkPriv/hasPriv 权限判定、authorize 联表生成 rights、用户创建/编辑时 group/groups 参数直接写入用户-组关联表且不校验可授予组、低权高层管理组(group_id=9)可把用户组改为管理员组(group_id=1)实现垂直提权，机制与原文一致；原文未给抓包原文，PoC 按原文源码片段构造已注明；affected_versions <= 9.1.2 来自原文『影响至最新版9.1.2(2017-04-19)』明确表述；产品名已匿名化；5 张外链图未本地化未核对
url: /docs/web/generic/auth/web-generic-auth-pm-app-user-group-assign-admin-escalation/
draft: false
kb_aliases:
- 项目管理应用 权限控制逻辑漏洞
- 高层管理组 提为管理员组
- group_id=1 管理员组 越权分配
- 用户管理 groups 参数 提权
- 低权用户组 修改用户组为管理员组
- 用户创建 group 参数 直接赋管理员组
---

## 一句话结论

某 PHP 项目管理应用（原文：截至 2017-04-19 的最新版 9.1.2 仍受影响）的权限控制只按「用户组 → module/method」授权表判定（`checkPriv()` → `hasPriv()`），但用户管理接口在创建/编辑用户时直接采信 POST 的 `group` / `groups[]` 参数写入用户-用户组关联表，不校验操作者是否有权分配「管理员组（group_id=1）」；默认拥有用户管理权限的较低权限用户组「高层管理」（group_id=9）因此可以在创建/编辑用户时把用户组改成 1，造出管理员账号或把任意账号提为系统管理员，实现垂直提权。

## 原理

- **入口鉴权**：`module/common/model.php` 的 `checkPriv()` 在每个请求入口执行：放行开放方法（`isOpenMethod`）、尝试 php_auth/cookie 登录后，若已登录则调用 `commonModel::hasPriv($module, $method)`，不通过就 `deny()`；未登录则跳转登录页。
- **hasPriv 的判定**：`$app->user->admin` 为真（超级管理员）直接返回 true；否则取 `$app->user->rights['rights'][$module][$method]`（module/method 小写化），存在后再检查 `acls['views']` 的菜单可见性等约束（`my`/`index`/`tree` 等菜单放行）。`rights` 来自 `module/user/model.php` 的 `authorize($account)`：按账号从「用户组权限表」（group → module, method）与「用户-用户组关联表」（account → group）联表，把该账号所属所有组的 (module, method) 全部标为 true。
- **用户组数据模型**：三张表——用户组表（含 `acl` 字段，默认空，acl 机制此时不起作用）、用户组权限表（组对应的 module 与 method）、用户-用户组关联表（account 对应的 group_id）。一个账号能访问哪些 module/method，完全由「其所属组在权限表中存在的 (module, method) 行」决定。
- **权限修改点**：`module/user/control.php` 的 `create()`（添加账号）与 `edit()`（修改账号资料）最终调用 `module/user/model.php` 的 `create()` / `update()`：
  - create：`if($this->post->group)` 直接把 `$this->post->account` 与 `$this->post->group` `insert` 进用户-组关联表；
  - update：`if(isset($_POST['groups']))` 先按 account 删除旧关联，再 `foreach($this->post->groups as $groupID)` 逐条 `replace` 进关联表。
  两个参数都直接取自请求，服务端没有「当前操作者可以授予哪些用户组」的校验。
- **逻辑冲突（根因）**：系统权限最高的是管理员组（group_id=1），拥有所有模块的权限。原文列出拥有「修改用户组」权限的用户组为 1 和 9——用户组 9 是「高层管理」组，权限低于管理员组，但用户管理接口不限制可分配的 group_id，它可以把别人或新账号的用户组改成 1，从而获得管理员组的全部权限。
- **为什么成立**：权限体系是基于 module/method 的粗粒度 RBAC，没有「组层级 / 可授予范围」概念；只要拥有 user-create 或 user-edit 对应的权限，就能通过 `group`/`groups` 参数写入任意 group_id（包括 1）。

## 触发条件

- 目标为受影响的该 PHP 项目管理应用版本（原文：影响至 2017-04-19 的最新版 9.1.2）。
- 攻击者拥有一个属于「高层管理」（group_id=9）这类较低权限用户组的账号——该组默认拥有用户管理（修改用户组）权限；或任一被授予用户创建/编辑权限的自定义组。
- 能登录后台并访问添加/编辑用户页面（有对应 module/method 权限即可）。
- 系统未单独限制「只有管理员组能分配管理员组」。

## 利用步骤

1. 前置：系统里有一个 group_id=9（高层管理组）的账号（原文复现中为 `test`）。
2. 用该低权账号登录后台，进入用户管理，添加一个新账号（原文为 `ceshi1234`）；或在编辑已有账号时操作。
3. 拦截添加/编辑用户的请求，把用户组参数改为管理员组：创建路径的 `group` 改为 1；编辑路径的 `groups[]` 改为 `1`，提交。
4. 服务端把 (account, 1) 写入用户-组关联表，该账号随即成为管理员组账号；用其登录即拥有系统管理员全部权限（原文：用高层管理用户组的账号成功添加了一个管理员组的账号）。

## PoC

原文未给出原始抓包文本（复现以界面截图记录，截图外链未本地化），以下请求按原文源码片段构造：

```
# 添加用户（model create()：$this->post->group）
POST /<user-create-route> HTTP/1.1
Host: target
Cookie: <group_id=9 账号的后台会话>
Content-Type: application/x-www-form-urlencoded

account=ceshi1234&password=<密码>&group=1

# 编辑用户（model update()：$_POST['groups'] 数组）
POST /<user-edit-route> HTTP/1.1
Host: target
Cookie: <group_id=9 账号的后台会话>
Content-Type: application/x-www-form-urlencoded

account=<目标账号>&groups[]=1
```

（路由与完整表单字段随版本不同，以目标页面实际表单为准；关键点是 `group`/`groups[]` 传 1。）

## 变体与关联

- 同类模式：RBAC 只校验 module/method、不校验「可授予角色/组范围」，具备用户管理权限的低权组即可把任意用户分配到管理员组。与「用户创建 API 的 role 字段批量赋值」「重复/遗留控制器 addRoles 越权」同属角色分配缺权限校验一类，但本例入口是正常的用户管理表单，前提是该低权组本身被授予了用户创建/编辑权限。
- 关联：该应用另有多起权限相关公开分析（programPriv 白名单越权、file::delete 缺对象权限校验等），说明其权限判定分散、易漏；审计同类 PHP 后台时可优先检查「组/角色分配」接口是否校验可授予集合。

## 检测与防御

- 检测：非管理员组账号调用用户创建/编辑接口时 `group`/`groups` 值指向管理员组（group_id=1）或其它高于自身的组；用户-组关联表中出现由低权组操作产生的 group_id=1 记录；`usergroup` 变更缺少操作者审计日志。
- 防御：在 create()/update() 写入用户-组关联表前校验「操作者有权授予目标 group」（仅管理员可分配管理员组，或定义组层级/可授予集合），不要直接信任 POST 的 `group`/`groups`；为管理员组授予增加独立权限点；记录并告警用户组变更。

## 局限

- 原文的 5 张截图（权限矩阵、复现步骤）为外链未本地化，无法核对截图细节；「用户组 1 和 9 拥有修改用户组的权限」「用户组 9 是高层管理组」来自原文文字描述。
- 原文未给出抓包原文与具体路由，PoC 参数名（`group`、`groups`）取自原文源码片段。
- 原文未给出修复版本与 CVE 编号。
