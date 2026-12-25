---
id: web-generic-sqli-mysql-update-duplicate-assignment-subquery
title: UPDATE SET 对同一字段重复赋值时后者生效：更新型注入点追加 field1=(子查询) 即可用查询结果覆盖字段
type: scenario
domain: web
path: web/generic/sqli
technique: mysql-update-duplicate-set-assignment-last-wins
tags:
- sqli
- mysql
- update-injection
- subquery
- assignment-order
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1223
  verified_at: '2026-12-14T06:24:00+08:00'
  notes: 已对照原文UPDATE重复字段赋值章节核对；同字段两次赋值后者生效的语义与payload一致；与既有update-set追加列赋值卡为不同手法
url: /docs/web/generic/sqli/web-generic-sqli-mysql-update-duplicate-assignment-subquery/
draft: false
kb_aliases:
- update 重复赋值
- 同一字段两次赋值
- update 注入子查询覆盖
- SET field1=a,field1=b
---

## 一句话结论

MySQL 单表 UPDATE 的 SET 列表按从左到右的顺序求值并逐项赋值，同一字段出现两次时后一次覆盖前一次；因此当注入点落在 `UPDATE ... SET field='<input>'` 的字符串位置时，追加 `,field=(子查询)` 就能把任意子查询结果写进该字段，在没有 UNION 回显的更新型注入点完成取数或提权。

## 原理

- MySQL 单表 UPDATE 的赋值顺序是确定的：按 SET 列表从左到右依次计算表达式并写入，后出现的赋值覆盖先前的值，重复字段不报错。
- 这意味着注入者不需要跳出原语句结构：`UPDATE users SET email='a', email=(select ...) WHERE id=1` 合法且最终 email 为子查询结果。
- 与 SELECT 注入不同，UPDATE 语句不返回结果集，无法用 UNION 回显；但应用通常会在更新后读取/回显该字段（个人资料页、登录校验），被覆盖的值就形成"写入-读回"的取数通道。
- 典型用法：把自己的密码/角色字段用子查询结果覆盖（如 `role=(select 'admin')`、`password=(select password from users where username='admin')`），或把 flag 写进可回显字段。
- 为什么成立：语法层面 SET 允许同一列重复出现，语义层面赋值顺序固定且后写生效，二者叠加使"追加赋值"成为一种不破坏原语句的注入手法。

## 触发条件

- 注入点位于 UPDATE 的 SET 子句内（资料修改、密码重置、订单更新等），且可追加逗号与新赋值而不破坏语法。
- 应用随后会读取或回显被改字段，或该字段影响权限/认证（可产生实际危害）。
- 目标行可由 WHERE 条件定位（如当前用户 id）。

## 利用步骤

1. 定位更新接口，确认参数被拼进 `SET field='...'`。
2. 在原值后闭合字符串并追加 `,field2=(子查询)`，注释掉剩余部分（如需要）。
3. 提交后访问会读取该字段的页面，确认写入成功。
4. 将子查询换成敏感数据源（管理员密码哈希、flag 所在列），或直接把权限字段改为高权限值。

## PoC

```sql
-- 应用原语句
UPDATE users SET email='a@a' WHERE id=1;
-- 注入后
UPDATE users SET email='a@a', email=(SELECT user()) WHERE id=1;
-- 最终 email 字段为子查询结果
```

## 变体与关联

- 若只能注入数值位置，可追加 `,role=1` 类直接赋值完成提权。
- 与二次注入组合：先写入恶意值，后续读取点再触发。
- 报错注入/时间盲注也可用于 UPDATE 位置取数（条件函数放子查询），本技巧解决的是"写回可读字段"这条最直接通道。

## 检测与防御

- 参数化查询；更新字段使用白名单映射，禁止用户输入拼入 SET 子句。
- 数据库账号最小权限，敏感字段（role、password）与普通资料字段分离更新接口。
- 检测：更新请求参数中出现逗号+字段名+等号的模式；同一字段在单条 UPDATE 中出现多次。
