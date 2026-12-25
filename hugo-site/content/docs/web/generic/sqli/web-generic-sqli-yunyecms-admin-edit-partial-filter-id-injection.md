---
id: web-generic-sqli-yunyecms-admin-edit-partial-filter-id-injection
title: YunyeCMS 2.0.2 后台编辑接口只过滤名称参数：id 仅 empty 检查拼入 COUNT/UPDATE 造成注入与盲注
type: scenario
domain: web
path: web/generic/sqli
technique: yunyecms-admin-edit-partial-filter-id-sqli
tags:
- web
- sqli
- php
- cms
- backend
- blind
- error-based
cve: []
affected_versions: 2.0.2
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1211
  verified_at: '2026-12-14T04:02:39+08:00'
  notes: 已对照原文全文与 21 张图片核对：后台部门编辑 edit_admin_department 与角色编辑 edit_admin_role 仅对名称参数 usafestr 过滤、id 仅 empty 检查后拼入 departmentid=$id/roleid<>$id 的 COUNT 与 UPDATE 语句，sqlmap 识别 boolean/error/time 三类注入，CNVD-2020-12871 标注正确，均与原文及截图一致；affected_versions 2.0.2 为原文明确版本。
url: /docs/web/generic/sqli/web-generic-sqli-yunyecms-admin-edit-partial-filter-id-injection/
draft: false
kb_aliases:
- 后台部门/角色编辑注入
- usafestr 漏过滤 id
- departmentid 注入
- roleid 盲注
- CNVD-2020-12871
---

## 一句话结论

YunyeCMS 2.0.2 后台部门编辑（de***.php → edit_admin_department）与角色编辑（role.php → edit_admin_role）只对 `departmentname`/`rolename` 等名称参数做 `usafestr` 过滤，`id` 参数仅做 `empty` 判断便拼进 `departmentid='$id'`、`departmentid<>$id`、`roleid<>$id` 等 SQL；攻击者持后台会话（或能访问未鉴权后台文件）即可用报错/布尔/时间盲注注入，sqlmap 可直接跑出库名数据。

## 原理

- 编辑入口从 POST 取参后转交 edit_admin_department/edit_admin_role：名称类参数被 `usafestr(trim(...))` 处理，但 `$id` 原样保留。
- `$id` 被拼进两类语句：`select count(*) ... where departmentname='$departmentname' and departmentid<>$id limit 1`（GetCount）与 `update ... set ... where departmentid='$id'`（department 场景），以及角色场景的 `where rolename='$rolename' and roleid<>$id limit 1`；均未参数化。
- role.php 根据查询结果返回"存在/不存在"，形成布尔盲注；department 场景可直接用 `extractvalue` 报错注入。
- 同类问题还出现在文章提及的 yunyecmsmodel.php 等文件，根因一致：只对部分参数做过滤，遗漏参与 SQL 拼接的 id。
- 部门注入对应 CNVD-2020-12871（原文标注）。

## 触发条件

- 目标为 YunyeCMS 2.0.2 后台接口（部门编辑 de***.php、角色编辑 role.php 等）。
- 能访问后台功能（多数需后台会话；原文也指出 lo***.php 等后台目录文件存在未鉴权的前台入口，可据此扩大面）。
- `id` 等参数未经过类型强转。

## 利用步骤

1. 登录后台或找到后台目录下未鉴权入口，定位部门/角色编辑请求（POST 含 `yyact=edit&id=...`）。
2. 对 `id` 注入探测：布尔（`id=1 and 1=1` / `and 1=2` 响应差异）、报错（`and extractvalue(1,concat(0x7e,(select database()),0x7e))`）、时间（`and sleep(5)`）。
3. 用 sqlmap 指向该 POST 参数，跑出库名与数据（原文 sqlmap 识别出 boolean-based blind、error-based、time-based 三类）。

## PoC

```text
POST /yunyecms2.0.2/admin.php?c=department&a=department_add&yyact=edit&id=<注入点>
参数 id 示例 payload：
  boolean: 1 and 1=1 / 1 and 1=2
  error:   1 and extractvalue(1,concat(0x7e,(select database()),0x7e))
  time:    1 and sleep(5)
```

```text
role.php 场景：id 参与 where rolename='...' and roleid<>$id limit 1，
按页面"存在/不存在"差异做布尔盲注。
```

## 变体与关联

- 注入点变体：部门编辑的 id 同时进入 COUNT 与 UPDATE 语句；角色编辑 id 进入 COUNT，构成盲注。
- 根因变体：任何"部分参数过过滤函数、参与拼接的参数漏网"的编辑接口都可套用本审计思路。
- 关联：[[web-generic-sqli-yunyecms-cookie-userid-forgery-frontend-injection]]（同 CMS 前台加密 Cookie 注入）；[[web-generic-sqli-error-based-extraction]]（报错注入选型）。
- 边界：原文版本 2.0.2，官方最新版已修复。

## 检测与防御

- 检测：后台编辑请求的 id 参数出现布尔/时间/报错特征；GetCount 类拼接 SQL 的调用点缺少类型强转。
- 防御：所有参与 SQL 的参数统一参数化或强类型化（id 用 `intval`）；不要只过滤部分字段；统一在 SQL 层转义；对后台接口做鉴权与请求审计。
