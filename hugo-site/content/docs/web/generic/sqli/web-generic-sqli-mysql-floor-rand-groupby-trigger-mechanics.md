---
id: web-generic-sqli-mysql-floor-rand-groupby-trigger-mechanics
title: MySQL floor(rand)+GROUP BY 报错注入的触发机制：虚表二次求值、种子序列与行数边界
type: scenario
domain: web
path: web/generic/sqli
technique: mysql-floor-rand-groupby-trigger-mechanics
tags:
- sqli
- mysql
- error-based
- floor
- rand
- group-by
- duplicate-entry
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1253
  verified_at: '2026-12-14T14:22:05+08:00'
  notes: 已对照原文核对；原文为本地 MySQL 4 行表实验（rand(1)/rand(-7) 序列与报错复现），注入形态 PoC 为通用写法，未在真实注入点复测
url: /docs/web/generic/sqli/web-generic-sqli-mysql-floor-rand-groupby-trigger-mechanics/
draft: false
kb_aliases:
- floor(rand) 报错注入原理
- 虚表二次求值
- Duplicate entry for key group_key
- rand 序列分析
- 报错注入不触发排查
- floor rand group by 触发条件
---

## 一句话结论

`floor(rand(x)*2)` 配 `GROUP BY` 的 `Duplicate entry` 报错并非任意种子、任意行数都触发：GROUP BY 建唯一键虚表时，键的“检查”与“插入”会分别求值一次 `rand()`，只有种子序列在这种动态交错中让“插入值”撞上已有键才报错——常用 `rand(0)`（floor 序列 0,1,1,…）在 ≥3 行表上必然触发；而“0,1,0 / 1,0,1 三位序列即可避免报错”的流行说法是错的，要保证不报错至少需确定 4 位，且只有 `0100`、`0011`、`1011`、`1100` 四种前缀安全。

## 原理

- **GROUP BY 的执行模型**：MySQL 为每行计算分组键，先在虚表（带唯一键的临时表）中查找该键是否存在；不存在则把该键插入虚表，存在则对已有分组做 `count(*)` 累加。
- **rand() 被计算多次**：MySQL 官方提示查询中使用 `rand()` 时该值可能被多次计算。在 `GROUP BY floor(rand(x)*2)` 中具体表现为：每行先求值一次做“键存在性检查”；若检查结果不在虚表中、需要插入，插入时**再次求值**得到实际插入的键。因此同一行的“检查键”和“插入键”可能不同，这是重复键报错的根源。
- **rand(0) 为什么触发**：`floor(rand(0)*2)` 的序列为 0,1,1,0,1,1,…。行 1 检查得 0（虚表无）→ 插入时重算得 1，虚表 {1}；行 2 检查得 1（已存在）→ 仅累加计数；行 3 检查得 0（虚表无）→ 插入时重算得 1 → 主键重复，报 `Duplicate entry '...' for key 'group_key'`。所以 `rand(0)` 在表 ≥3 行时触发，行数越多越稳。
- **三位序列说法为何错误**：检查与插入动态消耗序列位（行 1 检查用第 1 位、插入用第 2 位；若某行检查命中已有键，则该行只消耗 1 位，后续整体前移）。只知道前 3 位时，第 4 位仍可能让插入撞上已有键：如前缀 `0,1,0` 后接 1（即 `0101`），行 1 检查 0、插入 1（虚表 {1}），行 2 检查 0（无）、插入时重算得 1 → 重复。逐一枚举可得，无论后续序列如何都不报错的 4 位前缀**有且只有** `0100`、`0011`、`1011`、`1100`：它们在前两次插入后就把 0 和 1 都放进虚表，此后每行检查必然命中、不再插入。
- **rand(1) 的计数反常**：`floor(rand(1)*2)` 序列为 0,1,0,0,…。4 行表上实际执行 `select count(*) from 表 group by floor(rand(1)*2)` 不报错，结果为 0 和 1 各出现 2 次，而非按序列直观推出的“各 1 次”。原因是 rand 共执行 6 次：行 1 检查 0、插入重算得 1（2 次，虚表 {1}）；行 2 检查 0、插入重算得 0（2 次，虚表 {0,1}）；行 3、行 4 分别检查到 0、1 命中（各 1 次）。即虚表建立阶段每条插入消耗 2 个序列位，命中阶段每条只消耗 1 位。
- **对利用的意义**：报错注入 payload 必须选“会报错”的种子与足够行数的表；`rand(1)`、小行数表可能静默不出错。`rand(0)` 与 `information_schema.tables`（行数充足）是最稳的组合；`RAND(98)>0.5` 等布尔化变体同理依赖多行触发。

## 触发条件

- 存在 SQL 注入点，且注入表达式能作为 `GROUP BY` 的分组键被执行（数字型注入或可闭合引号）。
- MySQL 数据库，页面回显数据库错误信息（`Duplicate entry ... for key 'group_key'`）。
- 参与分组的表行数足够：`rand(0)` 需 ≥3 行；被分组的源表行数不足时不会触发。
- 种子序列与行数组合恰好产生“插入撞键”；用未知种子或 `rand(1)` 在小表上可能不报错。

## 利用步骤

1. 确认报错回显与注入点，先用 `select count(*) from 表 group by floor(rand(0)*2)` 的注入形态验证能触发 `Duplicate entry`。
2. 选择 `rand(0)` 种子并把分组源表设为行数充足的表（`information_schema.tables`），避免用小表。
3. 把待外带数据与分组键拼接：`concat((select database()), floor(rand(0)*2))` 作为分组键，数据随重复键错误回显。
4. 若未触发，排查：种子序列不对（换回 `rand(0)`）、源表行数不足（换大表）、MySQL 版本/优化器对 `rand()` 求值次数有差异。
5. 长数据用 `substr` 分段，或改用 updatexml/extractvalue、几何函数、GTID 等无序列依赖的报错函数。

## PoC

原文在本地 4 行表上的行为验证（非 Web 注入侧 PoC）：

```sql
-- 序列 0100：不报错
select floor(rand(1)*2) from referers;
-- 计数反常：0 与 1 各 2 次（rand 共执行 6 次）
select count(*) from referers group by floor(rand(1)*2);

-- 序列 0101：第 4 位让第二次插入撞键，报错
select floor(rand(-7)*2) from referers;
select count(*) from referers group by floor(rand(-7)*2);
-- ERROR 1062 (23000): Duplicate entry '1' for key 'group_key'
```

标准注入形态（把 `{payload}` 换成子查询）：

```sql
?id=1' AND (SELECT 1 FROM (SELECT count(*), concat(({payload}), floor(rand(0)*2)) x FROM information_schema.tables GROUP BY x) a)-- -
```

## 变体与关联

- 基础用法与各数据库报错函数总览见 [[web-generic-sqli-error-based-extraction]]；本卡补的是 `floor(rand)` 通道的触发边界与失败排查。
- `rand` 主键重复的其他写法（`CONCAT(({payload}), RAND(98)>0.5)`）与替代函数矩阵见 [[web-generic-sqli-mysql-alternative-error-functions-version-matrix]]。
- `having min(0)` 分组变体与 WAF 变形见 [[web-generic-sqli-mysql-error-payload-syntax-mutation]]。
- 变体：更换种子即更换序列，`rand(-7)` 的 0101 前缀天然触发重复；`rand(1)` 在 ≥4 行表上因 0100 前缀不触发，可作为“不报错”对照。

## 检测与防御

- 参数化查询；生产环境关闭详细数据库错误，统一通用错误页。
- WAF 覆盖 `floor(rand`、`group by` 与 `count(*)` 组合、`Duplicate entry` 特征参数。
- 检测：数据库/应用日志中出现 `Duplicate entry ... for key 'group_key'` 且伴随业务 SQL；同一参数反复触发分组键错误。
