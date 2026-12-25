---
id: web-generic-sqli-lingdang-crm-wxorder-crm-user-id-time-blind
title: 灵当 CRM 微信订单列表 crm_user_id 时间盲注：module=WxOrder&action=getOrderList 数字参数直拼 WHERE，且该入口未加载 360safe 全局过滤
type: scenario
domain: web
path: web/generic/sqli
technique: lingdang-crm-wxorder-crm-userid-concat-time-blind-sqli
tags:
- php
- sqli
- time-blind
- mysql
- crm
- filter-coverage
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1041
  verified_at: '2026-12-10T12:37:14+08:00'
  notes: 已对照原文与22图核对；if(crm_user_id>0) 后直拼 a.crm_user_id、1 AND (SELECT 9552 FROM (SELECT(SLEEP(4)))x) 实测 4034ms、入口未包含 360safe 过滤均与图6-7一致；已修正会话 Cookie 表述并删除 PoC 中未出现的 Cookie 行
url: /docs/web/generic/sqli/web-generic-sqli-lingdang-crm-wxorder-crm-user-id-time-blind/
draft: false
kb_aliases:
- WxOrder::getOrderList SQL 注入
- crm_user_id SLEEP(4) 时间盲注
- 灵当CRM 注入
- 360safe 过滤覆盖不全
- module=WxOrder SQLi
---

## 一句话结论

灵当 CRM 微信入口 `module=WxOrder&action=getOrderList` 把请求参数 `crm_user_id` 在只判断 `>0` 后直接拼进 `WHERE a.crm_user_id=<值>`，数字上下文无需引号闭合；并且该营销/微信入口目录没有包含系统其它入口使用的 `360safe` 全局过滤代码，`SLEEP` 等关键字可直达数据库，构造 `1 AND (SELECT 9552 FROM (SELECT(SLEEP(4)))x)` 即可得到约 4 秒延时，确认时间盲注。

## 原理

- **拼接点**：`WxOrder::getOrderList()` 先取 `$crm_user_id = $_REQUEST['crm_user_id']`，`if($crm_user_id > 0){ $where = " where b.deleted=0 and d.deleted=0 and a.crm_user_id=".$crm_user_id; }`，随后作为订单列表查询条件执行。参数未加引号、未做类型转换（`intval`）或预处理，属于数字型注入。
- **为什么不需要闭合引号**：拼接发生在 `=` 右侧的数字位置，输入 `1 AND (...)` 直接构成合法 SQL；这也让 `SLEEP` 表达式的嵌套子查询写法（MySQL 要求 `SELECT ... FROM (SELECT(SLEEP(N)))x` 形式）顺利执行。
- **过滤覆盖差异是第二层原因**：该系统在部分目录入口包含 `360safe` 的全局过滤文件，而 `marketing`/微信入口未包含，导致同一表单/参数在不同入口的可用 payload 不同。审计此类多入口老系统时要逐个入口确认“全局 WAF 代码是否被 include”，不能只看一个入口的过滤结论。
- **时间盲注 oracle**：页面在注入条件成立时延迟约 4 秒（用的是 `SLEEP(4)`），响应体无差异，按响应时间判断真假，可继续用 `IF(条件,SLEEP(4),1)`、`SUBSTR/ASCII` 逐字符拖库。
- **边界**：MySQL 数据库；`SLEEP` 若被 WAF/`disable_functions` 限制则改用 `BENCHMARK`、笛卡尔积等替代延时；原文仅验证延时（未继续拖库），且原文截图请求未携带 Cookie（该入口对 logincrm_userid 等无判空，会话非必需）。

## 触发条件

- 可访问 `/crm/WeiXinApp/marketing/index.php` 且 `module=WxOrder&action=getOrderList` 可达。
- `crm_user_id` 走到 `>0` 分支（传 `1` 即满足）。
- 数据库为 MySQL，`SLEEP` 未被禁用；入口目录未加载会拦截关键字的 360safe 过滤。
- 可观测响应时间（时间盲注）。

## 利用步骤

1. 基线请求 `crm_user_id=1`，记录正常响应时间。
2. 构造延时 payload：`crm_user_id=1 AND (SELECT 9552 FROM (SELECT(SLEEP(4)))x)`，观察响应约 4 秒。
3. 断言注入：`crm_user_id=1 AND (SELECT 9552 FROM (SELECT(SLEEP(4)))x)` 与 `crm_user_id=1 AND 1=2` 的时延差异；或把 `SLEEP(4)` 改为 `SLEEP(IF(1=1,4,0))` 验证可控性。
4. 拖库：基于时间逐字符取 `database()`、表名、管理员口令哈希（MySQL 常规 `SELECT IF(SUBSTR(...)=...,SLEEP(4),0)`），建议低频避免拖垮业务。
5. 若目标同时存在文件读取/上传功能，再评估结合利用（同系统另有 `data/pdf.php` 任意文件读取与原路由文件写入点）。

## PoC

```http
POST /crm/WeiXinApp/marketing/index.php?module=WxOrder&action=getOrderList&crm_user_id=1%20AND%20(SELECT%209552%20FROM%20(SELECT(SLEEP(4)))x) HTTP/1.1
Host: target:85
Content-Type: application/x-www-form-urlencoded
Content-Length: 0
```

```text
# 响应 HTTP/1.1 200 OK
# 实测响应约 4034 ms（正常请求毫秒级）→ 时间盲注成立
```

```php
// 拼接点形态
$crm_user_id = $_REQUEST['crm_user_id'];
if ($crm_user_id > 0) {
    $where = " where b.deleted=0 and d.deleted=0 and a.crm_user_id=".$crm_user_id;
}
```

说明：原文为授权审计演示，IP/会话需替换；payload 直接来自原文复现，未在本地复跑。

## 变体与关联

- 变体：同一分发器下 `Users/Ambassador/SmsSender/Articles` 控制器的方法同样逐个检查参数拼接；`order by`/`limit` 类数字位置还可尝试排序注入。
- 变体：若 `SLEEP` 被拦，用 `BENCHMARK(5000000,MD5(1))`、`GET_LOCK` 或大表笛卡尔积制造延时。
- 关联：[[web-generic-sqli-time-blind-if-sleep-intruder]]（时间盲注标准流程）、[[web-generic-sqli-blind-filter-bypass-functions]]（SLEEP/IF 被过滤的替代原语）、同文章 SSRF 卡 [[web-generic-ssrf-lingdang-crm-marketing-wxcrawler-file-get-contents]]。
- 边界：老系统多入口全局过滤 include 不一致是常见盲点，审计时要把每个入口的 bootstrap/include 链画出来。

## 检测与防御

- 检测：订单列表请求参数中出现 `AND/OR/SLEEP/BENCHMARK/子查询` 等关键字；同一来源请求响应时间周期性 ~4s；数据库慢查询日志中出现含 `SLEEP` 的语句；WAF 规则按入口目录单独配置并覆盖所有入口。
- 防御：所有 SQL 参数改用预处理/参数化查询，数字参数强制 `intval`；把 360safe/全局过滤在所有入口统一 include（但过滤不能替代参数化）；最小权限数据库账号；对 `SLEEP`/`BENCHMARK` 做数据库层拦截与慢查询告警。
