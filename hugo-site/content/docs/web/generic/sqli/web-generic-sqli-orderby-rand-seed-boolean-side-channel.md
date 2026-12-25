---
id: web-generic-sqli-orderby-rand-seed-boolean-side-channel
title: ORDER BY 子句 RAND(表达式) 种子布尔侧信道：order by winner is not null, RAND(<bool>)# 用行序差异当 oracle（sleep/benchmark 不可用时）
type: scenario
domain: web
path: web/generic/sqli
technique: order-by-rand-seed-boolean-side-channel
tags:
- sqli
- mysql
- order-by
- boolean-blind
- rand
- side-channel
- identifier-injection
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1305
  verified_at: '2026-12-15T18:58:49+08:00'
  notes: 已对照原文与 img/06 核对：ORDER BY winner IS NOT NULL, RAND(ascii(mid(database(),1,1))=103)# 真/假两套确定行序对比与截图一致；RAND(seed) 机制、stripos 禁 benchmark 而 sleep 不可用、4 表各一次 ORDER BY 的描述与源码一致。原文未明确受影响版本，--clear 不设；无 sources 字段，无竞赛名称。未实测复现。
url: /docs/web/generic/sqli/web-generic-sqli-orderby-rand-seed-boolean-side-channel/
draft: false
kb_aliases:
- ORDER BY RAND 种子盲注
- RAND(ascii(mid(...)))=103
- order by rand side channel
- 排序随机种子布尔盲注
- MySQL RAND(seed) 侧信道
---

## 一句话结论

注入点在 `ORDER BY` 后且 `sleep`/`benchmark` 等时间盲注手段被禁用时，可拼接 `ORDER BY <恒真表达式>, RAND(<布尔条件>)#`：MySQL 的 `RAND(N)` 以 N 为随机种子生成确定的伪随机序列，条件为真→种子 1、为假→种子 0，两种种子给多行数据排出可区分的行序；页面按排序结果回显数据表，行序差异即布尔 oracle，可据此逐字符猜解 `database()`、`@变量` 等任意表达式。

## 原理

- MySQL `RAND([N])`：不带参数每次随机；带整数 N 时用 N 初始化伪随机数发生器，同一 N 产生同一序列（同一行序），不同 N（如 1 与 0）产生不同的行序 → 排序结果是种子的确定函数。
- 注入点形如 `... ORDER BY `$input``。payload 先闭合反引号并追加第一个排序键 `winner` IS NOT NULL`（对每行恒为 TRUE，不区分行），第二排序键才是 `RAND(<表达式>)`：
  `SELECT * FROM march ORDER BY `winner` IS NOT NULL, RAND(ascii(mid(database(),1,1))=103)#`
  布尔表达式 1/0 作为种子 → 两套固定行序。
- 原文验证：库名 `glotto`，`ascii(mid(database(),1,1))=103`（'g'=103）为真、`=104` 为假，两次请求返回的 March 表行序明显不同（截图对比），因此能区分真假。
- 相比时间盲注：不依赖 sleep（被 stripos 禁 benchmark）、不需要多会话（get_lock 类）、不需要靠报错（updatexml 可能不可用）；只要求页面回显排序后的多行结果。
- 一次请求 4 张表各一次 ORDER BY，等于一次请求可做多个布尔询问（见排列组合编码卡）。

## 触发条件

- 存在可注入的 `ORDER BY` 子句（如反引号闭合后注入表达式）。
- 页面把查询结果（多行）按顺序展示，行序可见可区分。
- MySQL 允许在 ORDER BY 中使用 RAND() 与表达式/子查询；`sleep`/`benchmark` 不可用或被过滤。

## 利用步骤

1. 确认注入点与行序可回显（先用 `order=winner` limit 1#` 之类确认）。
2. 构造 `order=winner` IS NOT NULL, RAND(<布尔条件>)#`；先记录 <条件> 恒真(1)/恒假(0) 两种请求的页面行序作为基准。
3. 把要猜的表达式写成 `ascii(mid(database(),1,1))=103` 这类布尔式，比对返回行序与基准，逐字符/二分确定值。
4. 用脚本自动化（注意每次请求可能触发目标刷新其他状态时需保持会话）。

## PoC

```text
# 真：种子 1
GET /?order0=winner` IS NOT NULL, RAND(ascii(mid(database(),1,1))=103)#
→ SELECT * FROM march ORDER BY `winner` IS NOT NULL, RAND(ascii(mid(database(),1,1))=103)#

# 假：种子 0
GET /?order0=winner` IS NOT NULL, RAND(ascii(mid(database(),1,1))=104)#
→ 两种输入返回的行序不同（原文截图对比）
```

## 变体与关联

- 同族「ORDER BY 表达式布尔盲注」：位运算 `order by id|1 / id|2` 行序差分见 [[web-generic-sqli-orderby-bitwise-or-expression-blind]]；本卡是用 `RAND(seed)` 把布尔值映射成两套确定行序，适用于不能用位运算列时。
- `RAND` 种子序列机制（floor+rand 报错注入）见 [[web-generic-sqli-mysql-floor-rand-groupby-trigger-mechanics]]。
- 若 LIMIT 位置可注入可用 PROCEDURE ANALYSE 报错，见 [[web-generic-sqli-mysql-limit-procedure-analyse]]。
- 一次请求需要多个布尔询问时的容量设计见排列组合编码思路。

## 检测与防御

- 防御：ORDER BY 列名/方向白名单；不接受用户表达式拼接。
- 检测：请求参数出现 `RAND(`、`IS NOT NULL`、`,RAND`、`mid(`、`ascii(` 等 ORDER BY 表达式特征；同一参数短时间内高频请求。
