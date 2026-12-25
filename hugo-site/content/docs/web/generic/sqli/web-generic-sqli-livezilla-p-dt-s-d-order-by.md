---
id: web-generic-sqli-livezilla-p-dt-s-d-order-by
title: LiveZilla functions.internal.build.inc.php 的 p_dt_s_d 直接拼进 ORDER BY 排序方向：工单列表多组 q_sort 的 SQL 注入
type: scenario
domain: web
path: web/generic/sqli
technique: livezilla-p-dt-s-d-order-by-sqli
tags:
- php
- livezilla
- sqli
- order-by
- sort-injection
- product
cve: []
severity: high
confidence: medium
status: verified
affected_versions: LiveZilla Server before 8.0.1.1（8.0.1.0 及更低）
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1287
  verified_at: '2026-12-15T05:25:01+08:00'
  notes: '已对照原文及 23 张图核对：functions.internal.build.inc.php 596-605 行 q_sort 多组 ORDER BY 拼接 (!empty($_POST["p_dt_s_d"]) ? $_POST["p_dt_s_d"] : "ASC")（图17）、补丁 $sortdefdesc/$sortdefasc 白名单（图18）均与原文一致；原文未给 payload 与结果截图，卡内已如实标注并给出思路 payload（按 ORDER BY 语法位置调整），confidence medium 合理。affected_versions 初稿 before 8.0.1.1（8.0.1.0 及更低）与原文一致未改动；dedup rec=new，候选为其它产品 ORDER BY 注入卡；无 sources 字段，路径合法。未验证点：PoC 未复跑。'
url: /docs/web/generic/sqli/web-generic-sqli-livezilla-p-dt-s-d-order-by/
draft: false
kb_aliases:
- LiveZilla SQL注入
- FG-VD-19-086
- p_dt_s_d
- LiveZilla ORDER BY 注入
- functions.internal.build.inc.php
- q_sort 排序注入
---

## 一句话结论

LiveZilla Server 8.0.1.0 及更低版本的 `_lib/functions.internal.build.inc.php`（第 596-605 行）在组装工单列表排序时，把 POST 参数 `p_dt_s_d` 不做任何校验直接拼进 `GROUP BY ... ORDER BY ...` 的排序方向位置：`$q_sort["id"] = " GROUP BY ... ORDER BY ...`id` ".(!empty($_POST["p_dt_s_d"]) ? $_POST["p_dt_s_d"] : "ASC")." ..."`，多个 `$q_sort[...]` 项同用该参数，形成经典 ORDER BY SQL 注入。

## 原理

- **代码**：`_lib/functions.internal.build.inc.php` 第 596-605 行构造 `$q_sort` 数组，例如
  `$q_sort["id"] = " GROUP BY `".DB_PREFIX.DATABASE_TICKETS."`.`id` ORDER BY `".DB_PREFIX.DATABASE_TICKETS."`.`id` ".(!empty($_POST["p_dt_s_d"]) ? $_POST["p_dt_s_d"] : "ASC")." , `".DB_PREFIX.DATABASE_TICKETS."`.`last_update` DESC";`
  以及 `$q_sort["update"]`、`["priority"]`、`["wait"]`、`["status"]`、`["sub_status"]`、`["channel_type"]`、`["sub_channel"]` 等同样把 `$_POST["p_dt_s_d"]` 当排序方向拼接（原文截图见多行）。
- **为什么是漏洞**：`p_dt_s_d` 只判断非空，值原样插入 `ORDER BY 列 <此处>`——既没有被引号包裹也没有白名单，攻击者可以用 SQL 表达式/子查询/`if(...,sleep)` 等替代 `ASC/DESC`，实现报错或时间盲注（ORDER BY 位置不能用 UNION，但可用 `(select ...)`、`if()`、`procedure analyse` 等）。
- **触发入口**：工单/数据列表接口的 POST 请求会把 `$q_sort` 拼进查询（原文称“服务器确定参数 p_dt_s_d 是否通过 POST HTTP 请求发送，然后将其值直接输入到查询而不清除该值”）。
- **修复**：8.0.1.1 补丁改为白名单三元：`$sortdefdesc = !empty($_POST["p_dt_s_d"]) && $_POST["p_dt_s_d"] == "ASC" ? "ASC" : "DESC";`、`$sortdefasc = ... == "DESC" ? "DESC" : "ASC";`，后续 `$q_sort` 只使用 `$sortdefdesc`/`$sortdefasc`。

## 触发条件

- LiveZilla Server before 8.0.1.1（8.0.1.0 及更低）。
- 可访问触发 `$q_sort` 的工单列表类 POST 接口（需要发送 `p_dt_s_d`）。
- MySQL 允许在 ORDER BY 中使用子查询/函数/IF/SLEEP。

## 利用步骤

1. 向使用 `$q_sort` 的工单列表请求发送 POST，设置 `p_dt_s_d` 为注入表达式。
2. 用时间盲注验证：如 `p_dt_s_d=(SELECT SLEEP(5))` 或 `if(...,sleep(5),0)` 形式（原文未给具体 payload）。
3. 确认延迟后，换布尔/报错表达式盲注数据（按 ORDER BY 上下文语法调整）。
4. 修复对照：8.0.1.1 后只有精确 `ASC`/`DESC` 被接受。

## PoC

无完整 PoC（原文仅给代码截图、参数名 `p_dt_s_d` 与补丁截图，未给可复制的 payload 或结果截图）；思路 payload 形如 `p_dt_s_d=(SELECT SLEEP(5))`（按 ORDER BY 语法位置调整）。

## 变体与关联

- 同产品另一处 SQL 注入：[[web-generic-sqli-livezilla-p-ext-rse-blind-subquery]]（`p_ext_rse` 无引号 WHERE 注入）。
- 同类 ORDER BY / 排序注入：[[web-generic-sqli-craft-commerce-sort-orderby-time-blind]]、[[web-generic-sqli-bootdo-sort-order-token]]、[[web-generic-sqli-aspnet-sortname-orderby-updatexml]]、[[web-generic-sqli-jfinalcms-baseform-orderby-extractvalue]]。
- 边界：ORDER BY 位置不可用 UNION；白名单化排序方向即可修复。

## 检测与防御

- 修复：排序方向只接受 `ASC`/`DESC` 白名单（如 8.0.1.1 补丁的 `$sortdefdesc`/`$sortdefasc`）；排序字段同样白名单映射到固定列名。
- 检测：POST `p_dt_s_d` 不是 `ASC`/`DESC` 却非空；请求体含 `sleep(`、`select`、`if(`；响应时长异常。
- 防御：升级 LiveZilla 至 8.0.1.1+；WAF 拦 ORDER BY 相关关键字（补充手段）。
