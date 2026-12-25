---
id: web-generic-sqli-mysql-numeric-pi-version-expression-bypass
title: 数字字面量被过滤时用 pi()/version() 的算术组合构造小整数：floor(pi()) 代 3、ceil(version()) 代 6，0/1 用 !pi() 与 !(!pi())
type: scenario
domain: web
path: web/generic/sqli
technique: mysql-numeric-literal-expression-substitution
tags:
- sqli
- mysql
- waf-bypass
- numeric-filter
- expression
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1223
  verified_at: '2026-12-14T06:24:11+08:00'
  notes: 已对照原文数字被过滤章节的替代字符表核对；pi与version构造0到29各数字的映射与原文表格一致
url: /docs/web/generic/sqli/web-generic-sqli-mysql-numeric-pi-version-expression-bypass/
draft: false
kb_aliases:
- 数字绕过
- pi() 代替数字
- version() 算术构造数字
- 无数字注入
- 数字黑名单绕过
---

## 一句话结论

WAF 把 0–9 数字字面量全部过滤时，可用 MySQL 数学函数与版本函数构造小整数继续注入：`floor(pi())`=3、`ceil(pi())`=4、`ceil(pi()+pi())`=7、`floor(pi()*pi())`=9、`floor(version())`≈5、`ceil(version())`≈6，布尔取反 `!pi()`/`!(!pi())` 得到 0/1，再通过加减乘与 floor/ceil 组合出目标值。

## 原理

- SQL 表达式求值先于语法位置约束：任何接受数字字面量的位置（比较、LIMIT、UNION 列值、substr 偏移等）同样接受返回数值的表达式。
- `pi()` 恒返回 3.14159…；`floor/ceil` 取整得到 3/4 两个基元；`pi()+pi()` 等组合经 floor/ceil 覆盖更大范围（如 ceil(pi()+pi())=7、floor(pi()*pi())=9、ceil(pi()*pi())=10）。
- `version()` 返回形如 `5.7.23` 的字符串，参与数值运算时隐式转成前导数（5.x 取 5.7，8.x 取 8.x）；`floor(version())`、`ceil(version())` 因此与目标版本相关，构造 5/6（或 8/9）类基元。
- 逻辑取反 `!` 把任意非零值变 0、把 0 变 1，于是 `!pi()`=0、`!(!pi())`=1，`true+true`=2，补齐小整数。
- 为什么成立：WAF 只匹配字符 `0-9` 时看不到任何数字字符，而数据库最终求值得到的仍是合法整数，检查视图（字符黑名单）与执行视图（表达式求值）不一致。

## 触发条件

- 注入点存在数字黑名单/WAF 规则（如正则过滤 `[0-9]`），而函数名、运算符未被过滤。
- 数据库为 MySQL/MariaDB，`pi()` 恒可用；`version()` 的构造值取决于目标版本首位。
- 目标位置允许表达式（几乎所有数字字面量位置都允许）。

## 利用步骤

1. 确认数字被拦：`ORDER BY 1` 或 `AND 1=1` 被拦截/过滤。
2. 用基元表达式替换数字：`ORDER BY floor(pi())` 等价于 3 列；`AND !pi()=!pi()` 等价于 `0=0`。
3. 按需组合出更大数字：加法/乘法套 floor/ceil（如 29 = floor(pi()*pi()*floor(pi()))）。
4. 替换进原有 payload（UNION 占位、substr 偏移、ascii 比较值），继续常规注入流程。

## PoC

```sql
SELECT floor(pi());            -- 3
SELECT ceil(version());        -- 6（5.x 版本）
SELECT !pi(), !(!pi()), true+true, floor(pi()*pi());  -- 0,1,2,9
-- UNION 占位不再写 1,2,3
UNION SELECT !pi(), true+true, floor(pi())-- -
```

## 变体与关联

- 字符串数字也可用十六进制（`0x31`）、`char()`、`hex()` 表示，绕过"过滤数字但放行引号/十六进制"的场景。
- 数字型比较过滤时，也可用 `LIKE`/`REGEXP` 以字符串比较代替数值比较，见 [[web-generic-sqli-blind-filter-bypass-functions]]。
- 与空格/逗号/等号绕过同属"语法级变形"家族，见 [[web-generic-sqli-mysql-union-syntax-mutation-bypass]]。

## 检测与防御

- 参数化查询；LIMIT/ORDER BY 等必须为整型的位置先做整型转换再使用。
- WAF 规则不能只做字符黑名单，应结合语法/语义检测与参数类型约束。
- 检测：注入参数中出现 `pi(`、`version()` 参与算术、`floor(`/`ceil(` 包裹函数等异常表达式特征。
