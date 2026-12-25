---
id: web-generic-sqli-mysql-trailing-space-pad-name-check-fetch-mismatch
title: MySQL 非二进制比较忽略尾随空格 + 校验查询与取数查询字段不一致：注册「facebook␠␠」用自选 secret 通过 name+secret 校验，取详情只按 name 查命中官方行读出 flag
type: scenario
domain: web
path: web/generic/sqli
technique: mysql-trailing-space-pad-check-fetch-query-mismatch
tags:
- web
- sqli
- mysql
- trailing-space
- pad-space
- logic-flaw
- validation-bypass
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1308
  verified_at: '2026-12-15T21:02:40+08:00'
  notes: 已对照原文与图08-11核对：check_name_secret(name,secret) 校验查询与 get_product(name) 取数查询两段不一致；MySQL 非二进制比较忽略尾随空格（图11 author="cat  " 与 author="cat" 同返 apple 行）；添加 facebook+尾随空格再查看的流程与原文一致。未复跑。
url: /docs/web/generic/sqli/web-generic-sqli-mysql-trailing-space-pad-name-check-fetch-mismatch/
draft: false
kb_aliases:
- MySQL 尾随空格等价绕过
- PAD SPACE 校验绕过
- 校验与查询不一致
- 注册尾随空格同名产品
- name 校验 secret 查询
- trailing space bypass
---

## 一句话结论

一个产品管理应用把“查看自己产品详情”拆成两段查询：先用 `check_name_secret($name, sha256($secret))` 做 `SELECT name FROM products WHERE name = ? AND secret = ?` 校验，通过后再 `get_product($name)` 做 `SELECT name, description FROM products WHERE name = ?`。由于 MySQL 默认非二进制字符串比较忽略**尾随空格**（PAD SPACE/NO PAD 之前的语义：`'facebook'` 与 `'facebook   '` 相等），攻击者可先「添加产品」时把 name 写成 `facebook` 加若干尾随空格、secret 用自己的，从而让校验查询只命中自己插入的那一行；随后按 name 取详情时 `WHERE name = 'facebook   '` 同时匹配官方 `facebook` 行（含 flag description）并按结果集顺序返回官方行——校验与取数不是同一条查询，尾随空格把“同名不同 secret”的两行视作同名，flag 被读出。

## 原理

- **两段查询与不一致**：
  - `check_name_secret`（db.php）：`SELECT name FROM products WHERE name = ? AND secret = ?`，`bind_param("ss", $name, hash('sha256',$secret))`，命中任意行即 true；
  - `get_product`：`SELECT name, description FROM products WHERE name = ?`，**不再带 secret 条件**，`fetch_assoc()` 只取第一行。
  校验时 name+secret 绑定在一起，取数时只按 name——两行只要 name 等价就“串行”。
- **MySQL 尾随空格的等价语义**：默认 collation（如 utf8mb4_general_ci / latin1_swedish_ci 等 PAD SPACE）下，非二进制字符串比较会忽略（补齐）尾随空格：`'facebook' = 'facebook   '` 为真；原文图：`select title from flag where author="cat  ";` 与 `author="cat";` 返回同一行 `apple`。
- **利用步骤核心**：数据库初始化注释里含有官方产品行（facebook/messenger/instagram/whatsapp/oculus-rift，其中 facebook 的 description 是 FLAG_HERE）。攻击者走「Add your own product」插入 name=`facebook` + N 个尾随空格、secret=自己设的合法口令、description 任意。
  - 校验：`WHERE name='facebook   ' AND secret=sha256(我们的 secret)` → 命中我们刚插入的行（我们那行 name 正是带空格的）→ 校验通过；
  - 取详情：`SELECT name, description ... WHERE name='facebook   '` → MySQL 把带空格值与官方 `facebook` 视作相等，结果集包含官方行（先插入/主键更小，fetch 第一行即官方行）→ 返回的 description 就是 FLAG_HERE。
- **为什么成立**：应用把“本次请求校验的凭据”与“随后取数的条件”拆成两次无状态查询，name 不是唯一键且经过 MySQL 的尾随空格等价折叠；校验通过并不代表取到的就是你自己的行。
- **相关边界**：二进制/varbinary、`BINARY`/`utf8mb4_0900_ai_ci`(NO PAD) 或应用中 trim 后的 name 比较则失效；若 schema 对 name 有 UNIQUE 且插入时被 trim，则无法插入同名变体。

## 触发条件

- 应用有“添加/注册任意带 name 的记录 + name 与 secret（或密码哈希）校验 → 按 name 单独查询返回内容”的两段式逻辑（校验与取数查询的 WHERE 字段集合不一致）。
- 数据库为 MySQL（默认 PAD SPACE 式字符串比较忽略尾部空格）；name 列非二进制且没有在入库/查询前做 trim 或唯一键约束阻断。
- 官方/目标记录（带 flag 的内容）与攻击者可插入记录的 name 处于同一等价类（如对 name）+ 结果集中官方行排在前面（或可被 fetch_assoc 取到）。
- 攻击者能完成一次 add 与一次 view。

## 利用步骤

1. 审源码（db.php/view.php）：确认校验 `WHERE name=? AND secret=?`、取数 `WHERE name=?` 两段式；初始化注释泄露了官方产品名与 FLAG_HERE description。
2. 添加产品：name 填 `facebook` 紧跟若干空格（`facebook   `）——注意表单/后端可能校验 name 非空，空格放末尾；secret 用满足复杂度要求（10+ 位大小写数字）的自选值，description 随意。
3. 用自己的 name+secret 调 view：`check_name_secret` 命中自己的行（通过了 secret 校验）。
4. 同一请求进入 `get_product('facebook   ')`，MySQL 尾随空格等价匹配到官方 `facebook` 行，响应里 description 为 FLAG_HERE → flag。
5. 若 fetch 取到自己的行，可调整空格数量/多次插入，或换别的官方产品名重复。

## PoC

```text
POST /add.php   name=facebook%20%20%20&secret=MyS3cretPass1&description=x
GET  /view.php?name=facebook%20%20%20&secret=MyS3cretPass1
→ check_name_secret: WHERE name='facebook   ' AND secret=sha256('MyS3cretPass1') 命中自插行 → true
→ get_product: SELECT name, description FROM products WHERE name='facebook   '
→ MySQL 视 'facebook   ' 与 'facebook' 相等，结果集首行命中官方 facebook → description=FLAG_HERE
```

```sql
-- 原理验证（原文图）
select title from flag where author="cat  ";  -- 与 author="cat"; 等同，返回同一行
```

## 变体与关联

- 同根 MySQL 尾随空格等价的另一利用形态（注册 admin+空格登录越权）见 [[web-generic-sqli-mysql-trailing-space-pad-constraint-admin-login]]；本卡不是登录越权，而是「校验查询带 secret、取数查询只按 name」两段查询不一致被尾随空格击穿，触发条件/PoC 不同。
- 其它 SQL 约束/截断攻击：超长用户名截断覆盖 admin（[[web-generic-sqli-mysql-constraint-truncation-admin-overwrite]]）等同属 DB 比较/截断语义类。
- 边界：若比较为二进制（VARBINARY/BINARY 或 NO PAD collation）、name 入库时被 trim、或取数查询与校验合并为同一句，本链不成立。

## 检测与防御

- 合并校验与取数为单条带 secret 条件的查询（`SELECT ... WHERE name=? AND secret=?`），或校验通过后按主键/自增 id 取回刚验证的那一行，而不是二次按 name 查询。
- 对 name 做 trim 规范化并在入库前处理；name 列设唯一约束并明确 collation（需要区分时用 NO PAD/二进制比较）。
- 敏感内容（flag）不要与用户可创建的同名记录共处同一查询空间；限制用户自定义 name 与系统记录的命名空间。
- 检测：注册/添加记录 name 含尾随空白；同一 name 首次 add 后立即 view 命中不同 secret 行的异常序列。
