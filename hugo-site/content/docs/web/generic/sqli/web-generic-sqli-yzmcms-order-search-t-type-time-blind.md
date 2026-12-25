---
id: web-generic-sqli-yzmcms-order-search-t-type-time-blind
title: YzmCMS V5.7 会员订单搜索 t_type 字符串直接拼入 WHERE：数组才走预处理、字符串跳过导致时间盲注（需 yzm_order 有订单行）
type: scenario
domain: web
path: web/generic/sqli
technique: yzmcms-order-search-type-string-concat-time-blind
tags:
- sqli
- mysql
- time-based-blind
- yzmcms
- cms
- php
- prepared-statement-bypass
- sleep
cve: []
severity: medium
confidence: high
affected_versions: YzmCMS-V5.7（原文源码目录名，2020-07 下载的最新版；会员功能默认关闭）
status: verified
created: '2026-11-21'
updated: '2026-11-22'
verification:
  verified_by: verifier-V999
  verified_at: '2026-11-22T00:26:50+08:00'
  notes: 复核修复：一句话结论与原理中的 sink 已按原文截图 01（order.class.php 第 54/60 行）更正，使用 $t_type 变量且值外无引号，与截图实际代码一致，原先带引号的 $st_type 写法已消除；其余核对不变且与原文一致——application/member/controller/order.class.php、数组才预处理/字符串直接拼接、COUNT(*) 空表不求值需先在线充值建单（未配置支付报错但已建单）、注入 URL /member/order/order_search.html?of=id&or=DESC&dosubmit=1&&t_type=sleep(1)、实际 SQL AND type = sleep(1)、无 CVE、affected_versions YzmCMS-V5.7 见原文截图目录名、无 sources/URL。修复后与卡自身 PoC SQL 自洽；未复跑 PoC。
url: /docs/web/generic/sqli/web-generic-sqli-yzmcms-order-search-t-type-time-blind/
draft: false
kb_aliases:
- YzmCMS SQL注入
- t_type 时间盲注
- order_search 注入
- YzmCMS 订单搜索注入
- 数组预处理字符串拼接绕过
- sleep 注入需有数据行
---

## 一句话结论

YzmCMS V5.7 会员订单搜索把 `t_type` 直接拼进 `$where .= ' AND \`type\` = '.$t_type;`，框架只在参数为数组时才拆分做预编译、字符串参数走直接拼接，因此 `t_type=sleep(1)` 会进入 `SELECT COUNT(*) ... WHERE 1=1 AND type = sleep(1)` 形成时间盲注；由于零行时 WHERE 表达式不会被求值，必须先在 `yzm_order` 里产生至少一条订单（在线充值在未配置支付时报错但仍会建单），sleep 才会生效。

## 原理

- **源码缺陷**：`application/member/controller/order.class.php` 的 `order_search()` 从 `$_GET["t_type"]` 取值（`$t_type = isset($_GET["t_type"]) ? $_GET["t_type"] : 0;`），随后在拼接 `$where` 时写成 `$where .= ' AND \`type\` = '.$t_type;`；同文件其它参数（如 `status`）有 `intval()`，`searchinfo` 有 `safe_replace()`，而 `t_type` 没有任何整型/转义处理。
- **框架预处理被绕过**：该框架的查询构造在参数是数组时会手动拆分并做预编译绑定；`t_type` 传字符串时不走数组分支，值被原样拼进 SQL，预编译形同虚设。
- **时间盲注成立条件**：最终 SQL 形如 `SELECT COUNT(*) AS total FROM yzmcms.yzm_order WHERE 1=1 AND type = sleep(1);`。MySQL 对 `COUNT(*)` 的 WHERE 条件按行求值，表为空时没有行可求值、`sleep(1)` 不执行；因此需要先通过在线充值等功能在 `yzm_order` 中创建一条订单（未配置支付时页面报错，但订单记录已写入），之后 `sleep` 才会稳定延迟。
- 之后可用常规时间盲注条件（如 `if(substr(database(),1,1)='x',sleep(2),0)`）逐位取数据；原文以 `sleep(1)` 验证了注入与延迟。

## 触发条件

- 目标为 YzmCMS V5.7（原文 2020-07 最新版源码目录名），会员模块启用（原文提到会员功能默认关闭，因此实战面较窄）；
- 会员订单搜索接口 `/member/order/order_search.html` 可访问，`of`/`or`/`dosubmit`/`t_type` 等参数可控；
- `yzm_order` 表至少有一条订单数据（可先通过在线充值创建）；
- 数据库为 MySQL（`sleep()` 可用）。

## 利用步骤

1. 确认会员模块开启，访问订单搜索接口，观察正常查询。
2. 先造数据：使用在线充值功能创建订单；未配置支付会报错，但订单记录已在 `yzm_order` 中生成。
3. 注入验证：请求 `?of=id&or=DESC&dosubmit=1&&t_type=sleep(1)`，观察响应是否延迟约 1 秒；多试几次对比基线。
4. 时间盲注取数：把 `sleep(1)` 换成条件表达式（`if(...)`/`case when ... then sleep(2) else 0 end`），逐位判断库名、表名、管理员数据。
5. 注意：若订单表被清空，sleep 不再执行；每次测试前确认表中仍有数据。

## PoC

```text
# 注入 URL（原文）
/member/order/order_search.html?of=id&or=DESC&dosubmit=1&&t_type=sleep(1)

# 实际 SQL
SELECT COUNT(*) AS total FROM `yzmcms`.`yzm_order` WHERE 1=1 AND `type` = sleep(1);

# 前置：在线充值创建一条订单（未配置支付报错但订单已创建），否则零行不求值、sleep 不触发
```

说明：原文在本地 docker 环境（PHP 7 + Apache + MySQL 5.6）复现，截图显示预编译分支绕过与 sleep 延迟；本卡未复跑。

## 变体与关联

- 变体：同类「数组才预处理、字符串直接拼接」的框架/ORM 写法，可替换其它参数与注入类型（布尔/报错/联合）。
- 时间盲注前置数据条件：COUNT/聚合查询中 WHERE 表达式需要至少一行参与求值，空表时延时类 payload 失效，可先用业务功能造数据。
- 关联：通用时间盲注/条件表达式构造见 web/generic/sqli 目录相关卡片；CMS 会员模块默认关闭时实战价值有限，需先确认功能开启。

## 检测与防御

- 应用侧：`t_type` 强制 `intval()` 或白名单映射；统一使用参数化查询，不要按「数组/字符串」分叉处理用户输入。
- 检测：监控订单搜索请求中 `t_type` 含 `sleep(`、`if(`、`case when`、引号/括号等特征；数据库慢查询日志中出现 `type = sleep(...)`；对会员接口异常延时做基线告警。
- 部署：不需要会员功能时保持默认关闭，减少暴露面；WAF 对 `sleep(`、`benchmark(` 等时间函数加规则。
