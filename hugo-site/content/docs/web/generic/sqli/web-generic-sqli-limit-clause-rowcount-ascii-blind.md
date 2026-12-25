---
id: web-generic-sqli-limit-clause-rowcount-ascii-blind
title: LIMIT 数量位行数盲注：PostgreSQL 下把 ascii(substr(...)) 放进 LIMIT，用返回行数编码字符 ASCII 值
type: scenario
domain: web
path: web/generic/sqli
technique: sqli-limit-clause-rowcount-ascii-blind
tags:
- sqli
- blind
- postgresql
- limit
- order-by
- ascii
- substr
- pagination
- web
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1293
  verified_at: '2026-12-15T06:21:19+08:00'
  notes: 已对照原文与2张截图核对：/albums.php?page=2&num_max=20、ORDER BY+LIMIT 阻断 UNION、ascii(substr(...)) 置入 LIMIT 行数位以返回行数编码 ASCII、需≥127条相册、console 数 DOM 节点还原字符，均与原文一致；图02 实际选择器为 .cont-img-foto（正文按原文文字写 .ALBUM_CLASS），非实质错误；原文为私有赏金案例未标注受影响版本，无 versions 字段正确。修正正文错字一处（语语句→语句）。
url: /docs/web/generic/sqli/web-generic-sqli-limit-clause-rowcount-ascii-blind/
draft: false
kb_aliases:
- LIMIT 子句盲注
- LIMIT 行数盲注
- 返回行数盲注
- PostgreSQL LIMIT 盲注
- num_max 分页参数注入
---

## 一句话结论

当注入点落在 `ORDER BY ... LIMIT 0,<数值>` 的 LIMIT 行数位、且 UNION 无法用（ORDER BY 与 LIMIT 同现，子查询结果不能拼进当前结果集）、错误回显也不可用时，可以把 `ascii(substr((select ...),N,1))` 直接当作 LIMIT 的返回行数：数据库返回 N 行，页面就渲染 N 个条目，**统计 DOM 中条目数量即得到该字符的 ASCII 码**，逐位即可盲注出 `version()` 等任意子查询结果。PostgreSQL（以及任何强制 LIMIT 为数值、并对数值表达式求值的 DBMS）都成立。

## 原理

- **注入点上下文**：原始查询形如 `SELECT * FROM tbl_albums WHERE page=2 ORDER BY album_date ASC LIMIT 0,<num_max>`。参数 `num_max` 是"每页相册数量"，位于 LIMIT 第二个参数（计数，非 OFFSET），是数字上下文，引号被转义，但 `\` 等会触发语法错误并作证 DBMS 为 PostgreSQL（错误里出现 `LIMIT 20\ OFFSET 0`）。
- **UNION 不可用**：`ORDER BY` 与 `LIMIT` 同时出现在一条语句里时，UNION 需要把两侧结果集拼在一起再排序/截断，UNION 注入的"额外行"拿不到排序上下文（且 PostgreSQL 不允许在 UNION 的 ORDER BY 位置做这种拼装）；MySQL 上还能靠报错/子查询，PostgreSQL 上此路不通。
- **为什么用 ascii() 包一层**：PostgreSQL 要求 LIMIT 的参数是数字，直接 `LIMIT 0,substr((select version()),1,1)` 会报"LIMIT must be numeric"类的错（substr 返回 text）。套上 `ascii()` 后 `ascii(substr(...))` 是整数表达式，合法；于是 LIMIT 的"取多少行"变成"取 该字符 ASCII 码 这么多行"。
- **行数即信道**：设 `version()` 第一个字符为 `P`（ASCII 80），则 `LIMIT 0,ascii(substr((select version()),1,1))` 等价于 `LIMIT 0,80`，查询恰好返回 80 行；页面按行渲染相册卡片，DOM 里就能数到 80 个卡片。同理第二位 `o`=111 返回 111 行。把行数再做 `String.fromCharCode(n)` 就还原出字符。
- **前置条件：行数要够**：因为 LIMIT 计数最大可能需要 127（可打印 ASCII 上限），需要在库里造出 ≥127 条满足 WHERE 条件的记录（原文用 Burp Intruder 批量创建约 200 个相册，127 个就够），否则假想返回行数被截断到实际行数，字符区分不出来。
- **客户端自动化**：用浏览器 console 的 `document.querySelectorAll('.ALBUM_CLASS').length` 数 DOM 节点得到 ASCII 值，`String.fromCharCode(N)` 转回字符；脚本化循环即可逐位抽全文。

## 触发条件

- 存在 SQL 注入，且注入参数被直接拼进 `LIMIT`（或 OFFSET）的数值位置（常见于分页参数 `num_max`/`pageSize`/`limit`/`count`）。
- 注入前后 SQL 带 `ORDER BY`，使 UNION 路线不可用；或当事人只找到这条可用的回显信道。
- DBMS 接受数值表达式作为 LIMIT 参数（PostgreSQL 成立；MySQL 亦可用但更常走报错/UNION）。
- 页面会把查询返回的每一行渲染成可见元素（列表/相册/搜索结果），攻击者能计数（可手工数或浏览器 console 数）。
- 表中满足查询条件的行数 ≥ 127，或攻击者能通过业务接口先造足够多的数据。
- 单次请求的吞吐可控，能承受逐字符、按 127 枚举或二分提速的请求量。

## 利用步骤

1. 找到分页参数（如 `/albums.php?page=2&num_max=20`），先 `'`、`"`、`\` 试探：`\` 让 DBMS 报错（PostgreSQL），并确认 `num_max` 在 `LIMIT 0,<input>` 的数值位。
2. 确认 ORDER BY + LIMIT 使得 UNION 不可用（可先试 `LIMIT 1 union select ...` 之类确认失败），转向行数 oracle。
3. 批量创建数据：用 Burp Intruder 反复打"新建相册"接口约 200 次，让满足 WHERE 的行数 ≥ 127。
4. 验证 oracle：提交 `num_max=ascii(substr((select version()),1,1))`，数页面上的相册卡片数，应与 `version()` 首字符 ASCII 一致（如 `P` → 80）。
5. 逐位抽取：`num_max=ascii(substr((select version()),N,1))`，N 递增；把每位的行数 `String.fromCharCode` 还原成文本。可扩展成任意子查询：`(select table_name from information_schema.tables offset K limit 1)` 等。
6. 若要提速：把 `ascii(...)` 换成 `ascii(...) > M` 落到 LIMIT 里（布尔值对 PostgreSQL 不合法，此时换法：`LIMIT 0, case when (ascii(...)>M) then 127 else 0 end`）做二分，减少请求量。

## PoC

```sql
-- 原始查询（num_max 拼入 LIMIT 0,<INPUT>）
SELECT * FROM tbl_albums WHERE page=2 ORDER BY album_date ASC LIMIT 0,<INPUT>;

-- 逐字符提取：payload = num_max
ascii(substr((select version()),1,1))       -- 'P' -> 80，页面返回 80 个相册卡片
ascii(substr((select version()),2,1))       -- 'o' -> 111

-- 任意子查询同理
ascii(substr((select current_database()),1,1))
```

```javascript
// 浏览器 console：行数 -> 字符
document.querySelectorAll('.ALBUM_CLASS').length   // 例如 80
String.fromCharCode(80)                            // "P"
```

## 变体与关联

- **OFFSET 位同法**：`LIMIT <expr> OFFSET <expr>` 里把 OFFSET 也能塞 `ascii(substr(...))`，用"偏移后第一行的内容"或行数间接判断（OFFSET 越大偏移越后，行数会减少），同样可作为 oracle。
- **二分加速**：用 PostgreSQL 的 `CASE WHEN (条件) THEN 127 ELSE 0 END` 放进 LIMIT，把"是多少"变成"是否 > 阈值"，把 127 次枚举压到 ~7 次请求。
- **其它 DBMS**：MySQL 的 `LIMIT` 同样接受整数表达式，可在 ORDER BY+LIMIT 限制 UNION 时套用；SQL Server 用 `TOP (expr)`（在 SELECT 位置，非 LIMIT）。
- **关联**：ORDER BY 位注入（`order by (case when ... then 1 else 2 end)`）的盲注思路；`LIMIT` 位报错注入；分页参数导致的越权/信息泄露。

## 检测与防御

- 分页/数量参数一律参数化或强制取整（`intval()` / 白名单），不要把用户输入拼进 LIMIT。
- 对错误回显统一拒绝详细 SQL 错误（`\` 报错泄露 DBMS）。
- WAF 侧关注 LIMIT/OFFSET 位置出现 `ascii(`、`substr(`、`case when`、`(select` 等函数或子查询。
- 监控同一参数被高频请求、值在 0..127 反复抖动（枚举特征）。
- 应用层限制批量新建资源的速率，增加"造 127 条数据"的成本。
