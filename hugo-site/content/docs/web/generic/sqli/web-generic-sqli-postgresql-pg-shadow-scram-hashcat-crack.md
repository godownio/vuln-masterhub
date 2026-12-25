---
id: web-generic-sqli-postgresql-pg-shadow-scram-hashcat-crack
title: PostgreSQL 注入读取 pg_shadow 口令哈希：SCRAM-SHA-256 用 hashcat -m 28600 离线爆破
type: scenario
domain: web
path: web/generic/sqli
technique: postgresql-pg-shadow-scram-hash-offline-crack
tags:
- sqli
- postgresql
- credential-access
- pg-shadow
- scram-sha-256
- hashcat
- password-cracking
- rockyou
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1156
  verified_at: '2026-12-13T12:38:42+08:00'
  notes: 已对照原文及全部图片核对，pg_shadow取SCRAM-SHA-256哈希与hashcat模式28600破解截图一致
url: /docs/web/generic/sqli/web-generic-sqli-postgresql-pg-shadow-scram-hashcat-crack/
draft: false
kb_aliases:
- pg_shadow 读密码哈希
- PostgreSQL SCRAM-SHA-256 破解
- hashcat 28600
- 数据库用户弱口令
- pg_authid 口令哈希
- 数据库凭据离线爆破
---

# 一句话结论

当 SQL 注入以超级用户（或被显式授权读取系统表的角色）执行时，可 `SELECT usename, passwd FROM pg_shadow` 批量取出数据库账号口令哈希；PostgreSQL 现代版本默认 SCRAM-SHA-256 格式 `SCRAM-SHA-256$<迭代>:<salt>$<StoredKey>:<ServerKey>`，整行可直接交给 `hashcat -m 28600` 配合 rockyou 等字典离线爆破出明文，随后用于数据库直接登录或口令复用横向移动。

# 原理

- `pg_shadow` 是 PostgreSQL 的向后兼容视图，列出可登录角色（`rolcanlogin`）的属性，`passwd` 列即 `pg_authid.rolpassword` 的口令哈希；`pg_shadow`/`pg_authid` 默认只有超级用户可读（也可被显式 GRANT 给其他角色）。
- 数据库不会存储明文口令，攻击者拿到哈希也无法直接用于登录（SCRAM 认证需要由明文派生的证明），因此拿到哈希后要做的是一次**离线**字典/暴力破解——不受目标系统的登录失败锁定、速率限制与审计约束。
- SCRAM-SHA-256 哈希结构：`SCRAM-SHA-256$<迭代次数>:<base64 salt>$<base64 StoredKey>:<base64 ServerKey>`。hashcat 模式 28600（PostgreSQL SCRAM-SHA-256）直接接受该完整字符串，按迭代次数与 salt 计算候选口令的派生值比对。
- 旧版本 PostgreSQL 的 `md5<32位hex>` 格式用 hashcat 模式 12 破解，思路完全一致。
- 破解成功的条件通常是弱口令：数据库账号常被复用为运维/应用默认口令，命中 rockyou 之类通用字典的概率不低；`pg_shadow` 还带 `valuntil`、`useconfig` 等字段可辅助判断账号用途。
- 危害链：哈希离线破解 → 明文口令 → `psql`/应用直连数据库（可能已是超级用户）→ 口令复用尝试 SSH/其他业务 → 数据窃取或进一步提权。

# 触发条件

- 存在 SQL 注入，且执行查询的数据库角色为超级用户或被授予 `pg_shadow`/`pg_authid` 的 SELECT 权限（普通业务角色默认读不到）。
- 注入点能把查询结果带出：直接 UNION 回显、报错/盲注，或借 `query_to_xml` 等执行器+布尔通道逐字节带出。
- 目标账号使用弱口令/字典词，或攻击者有足够算力做暴力枚举。
- 攻击侧可运行 hashcat（GPU 更佳）。

# 利用步骤

1. **枚举可登录角色**：`SELECT usename FROM pg_shadow;` 找到关注账号（应用账号、DBA、题目指定用户等）。
2. **取哈希**：`SELECT usename, passwd FROM pg_shadow WHERE usename='app_user';`。有回显直接读；盲注则逐字节带出（可套用 ORDER BY CASE 行序 oracle 或 query_to_xml 动态查询绕过关键字过滤）。
3. **保存哈希**：把 `SCRAM-SHA-256$...` 整行写入 hash.txt（一行一个）。
4. **离线破解**：`hashcat -m 28600 hash.txt rockyou.txt`；用 `--show` 查看结果。旧格式 `md5...` 换 `-m 12`。
5. **验证与横向**：用破解出的明文尝试 `psql -h host -U app_user`、应用连接串或其他复用该口令的服务；成功后评估该角色的权限（是否超级用户、可读哪些库）。
6. **收尾**：记录命中字典行、破解耗时与后续访问证据，避免对生产库高频盲注触发告警。

# PoC

```sql
-- 1) 枚举可登录角色并取口令哈希
SELECT usename, passwd FROM pg_shadow;
SELECT passwd FROM pg_shadow WHERE usename = 'app_user';
-- 返回示例：SCRAM-SHA-256$4096:<base64-salt>$<base64-StoredKey>:<base64-ServerKey>
```

```bash
# 2) 整行哈希写入文件后离线字典破解（SCRAM-SHA-256）
hashcat -m 28600 hash.txt /usr/share/wordlists/rockyou.txt
hashcat -m 28600 hash.txt --show

# 旧版 MD5 格式：md5<32hex>
hashcat -m 12 hash.txt /usr/share/wordlists/rockyou.txt
```

```sql
-- 3) 用破解出的口令直连（成功后确认角色权限）
-- psql "host=target dbname=postgres user=app_user password=<cracked>"
SELECT current_user, usesuper FROM pg_user WHERE usename = current_user;
```

# 变体与关联

- 直接读底层目录：`pg_authid.rolpassword` 与 `pg_shadow.passwd` 同源，任一可读即可；`pg_shadow` 只含可登录角色，`pg_authid` 含全部角色。
- 哈希带出通道：有回显时 UNION 直接取；无回显时用布尔/时间盲注逐字节还原（见 [[web-generic-sqli-postgresql-order-by-case-order-flip-blind]]、[[web-generic-sqli-postgresql-clause-blind-extraction]]）；`select` 被 WAF 拦截时用 [[web-generic-sqli-postgresql-query-to-xml-dynamic-sql-select-bypass]] 的 `query_to_xml` 包装。
- 高权限延伸：超级用户口令到手后可进一步 `COPY ... TO PROGRAM`、`lo_export` 写文件等（见 [[web-generic-sqli-postgres-copy-to-program-rce]]、[[web-generic-sqli-postgresql-lo-import-file-read-write]]）。
- 变体：`pg_shadow` 被限制时可尝试 `pg_user`（不含哈希）、`pg_authid`；SCRAM 迭代次数高会显著降低爆破速度，需调整字典/规则策略。
- 边界：应用账号非超级用户且未被授权时查询直接报权限错误；强随机口令使字典/规则爆破不可行；哈希相同 salt/迭代下无法用彩虹表。

# 检测与防御

- 防御：应用/业务数据库账号严格禁止超级用户，撤销不必要的系统表 SELECT 授权；数据库口令使用高强度随机值并定期轮换，禁止与 SSH/应用口令复用。
- 检测：SQL 审计中出现 `pg_shadow`、`pg_authid`、`rolpassword`、`passwd` 的查询（尤其非运维来源）；对 `pg_shadow` 全表读取告警；监控异常 `psql` 登录与失败认证。
- 加固：开启 `log_statement=all` 或 pgaudit 记录系统表访问；对数据库账号做登录来源限制（pg_hba）；离线破解无法在数据库侧发现，重点放在防泄露（修复注入、最小权限）与口令强度上。
- 响应：确认泄露后立即轮换所有数据库账号口令、收敛超级用户、排查口令复用到的其他系统。
