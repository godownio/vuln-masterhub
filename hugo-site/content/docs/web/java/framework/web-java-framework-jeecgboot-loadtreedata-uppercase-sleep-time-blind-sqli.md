---
id: web-java-framework-jeecgboot-loadtreedata-uppercase-sleep-time-blind-sqli
title: JeecgBoot /sys/dict/loadTreeData 时间盲注：FUN_SLEEP 校验早于 toLowerCase，大写 SLEEP 直接绕过
type: scenario
domain: web
path: web/java/framework
technique: jeecgboot-loadtreedata-uppercase-sleep-filter-order-bypass
tags:
- sqli
- java
- jeecgboot
- time-blind
- sleep
- case-bypass
- filter-bypass
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
affected_versions: JeecgBoot 3.5.3（原文分析版本）
verification:
  verified_by: verifier-V1024
  verified_at: '2026-12-10T04:07:11+08:00'
  notes: 已对照原文与截图核对：图04 loadTreeData 拼 dictCode=tbname,text,code,condition 后 filterContent；图05/07 确认 checkSqlAnnotation 先于 toLowerCase；图08 diff 精确确认 FUN_SLEEP 原正则 sleep\(([\d\.]*)\) 无 CASE_INSENSITIVE、修复加 CASE_INSENSITIVE；exp (SELECT 6240 FROM (SELECT(SLEEP(5)) AND 1=1)vidl) 与原文一致，大写 SLEEP 绕过成立；原文还指出 parseSql 等同样受影响，卡内已述。affected_versions 按原文分析版本 JeecgBoot 3.5.3 保留。dedup 候选（api/getDictItems regex 盲注、dict getDictItems filterSql、3.4.x 黑名单等）均为不同端点/根因，非同一链；未本机复跑。
url: /docs/web/java/framework/web-java-framework-jeecgboot-loadtreedata-uppercase-sleep-time-blind-sqli/
draft: false
kb_aliases:
- JeecgBoot loadTreeData 时间盲注
- 大写 SLEEP 绕过
- FUN_SLEEP 大小写缺陷
- filterContent 执行顺序错误
- checkSqlAnnotation 绕过
- jeecg 3.5.3 时间盲注
---

## 一句话结论

JeecgBoot 3.5.3 的 `/sys/dict/loadTreeData` 会把 `tableName/text/code/condition` 拼成 `dictCode` 交给 `SqlInjectionUtil.filterContent()` 过滤；`filterContent` 先调用 `checkSqlAnnotation(value)` 用正则 `sleep\(([\d\.]*)\)` 拦截 `sleep`，之后才执行 `value = value.toLowerCase()`。由于该正则区分大小写，参数里写大写 `SLEEP(5)` 不会命中，小写化后黑名单也不含 `sleep`，注入 SQL 正常执行，可用 `(SELECT 6240 FROM (SELECT(SLEEP(5)) AND 1=1)vidl)` 做时间盲注。

## 原理

- **入口**：`SysDictController#loadTreeData`（GET，`@RequestMapping(value="/loadTreeData")`）接收 `pid/pidField/tableName/text/code/hasChildField/converIsLeafVal/condition` 等参数，拼出 `dictCode = tbname + "," + text + "," + code + "," + condition`，先 `SqlInjectionUtil.filterContent(dictCode)`，再经 `dictQueryBlackListHandler.isPass(dictCode)` 后调用 `sysDictService.queryTreeList(query, tbname, text, code, ...)` 执行查询。
- **filterContent 顺序缺陷**：
  1. `if (value == null || "".equals(value)) return;`
  2. `checkSqlAnnotation(value)` —— 此处 `FUN_SLEEP` 正则为 `sleep\(([\d\.]*)\)`（未加 `CASE_INSENSITIVE`），且只匹配小写 `sleep`；
  3. `value = value.toLowerCase()`；
  4. 再按 `XSS_STR`（含 `exec/insert/delete/update/drop/chr/mid/char/declare/user()` 等）做小写匹配。
  因此大写 `SLEEP` 在步骤 2 不匹配、在步骤 3 被转成 `sleep`，但步骤 4 的黑名单里没有 `sleep`，检查全部通过。
- **为什么能执行**：`condition` 等参数最终以字符串拼接方式进入字典树查询 SQL（同接口其它参数也直接进表名/字段名），MySQL 在语句中执行 `SLEEP(5)`，按响应时间差构成时间盲注 oracle；`(SELECT 6240 FROM (SELECT(SLEEP(5)) AND 1=1)vidl)` 是原文给出的验证 payload。
- **影响面**：文章指出同样使用该 `filterContent` 的 `parseSql` 等其它 SQL 查询路由也受此顺序缺陷影响。
- **修复**：`FUN_SLEEP` 改为 `Pattern.compile("sleep\\(([\\d\\.]*)\\)", Pattern.CASE_INSENSITIVE)`，使大小写都在小写化之前被匹配。

## 触发条件

- JeecgBoot 3.5.3（原文分析版本）或包含相同 `filterContent`/`checkSqlAnnotation` 顺序缺陷的版本。
- 可访问 `/sys/dict/loadTreeData`（是否需要登录取决于接口权限；文章未把认证列为前提）。
- 数据库为 MySQL/MariaDB（`SLEEP`、子查询语法）。
- 注入参数（如 `condition`）能拼进执行的 SQL，且响应时间可观测。

## 利用步骤

1. 请求 `loadTreeData`，用合法参数确认接口正常返回并记录基线耗时。
2. 在 `condition`（或 `tableName/text/code` 中被拼接的位置）注入大写 `SLEEP` 子查询：`(SELECT 6240 FROM (SELECT(SLEEP(5)) AND 1=1)vidl)`。
3. 观察响应是否延迟约 5 秒，确认时间盲注成立（小写 `sleep` 会被 `checkSqlAnnotation` 拦截，必须大写绕过）。
4. 用 `SLEEP` 与布尔条件组合逐字符取数据，如 `... AND (SELECT ...)=...` 配合 `SLEEP(5)`；也可改用条件分支 `IF(...,SLEEP(5),0)` 等变体（需自行确认 `IF` 未被黑名单拦截）。
5. 同源路由（如 `parseSql` 等）复用同一 payload 验证。

## PoC

```text
GET /jeecg-boot/sys/dict/loadTreeData?tableName=sys_user&text=username&code=username&hasChildField=&converIsLeafVal=1&condition=(SELECT%206240%20FROM%20(SELECT(SLEEP(5))%20AND%201=1)vidl)&pid=admin&pidField=username HTTP/1.1
Host: target
# 响应延迟约 5 秒即确认注入；把 SLEEP 写成小写会被 checkSqlAnnotation 拦截
```

```sql
(SELECT 6240 FROM (SELECT(SLEEP(5)) AND 1=1)vidl)
```

说明：注入参数位置按目标实际拼接点调整；原文未给出完整 HTTP 报文，PoC 未在本机复跑。

## 变体与关联

- 同版本相邻问题：`DictQueryBlackListHandler` 表别名绕过见 [[web-java-framework-jeecgboot-dict-table-alias-blacklist-bypass-admin]]；3.9.1 字典黑名单的其它绕过（`select%0a`、`current_user`、`innodb_table_stats`、`_tableFilterSql` 透传）见 [[web-java-framework-jeecgboot-dict-blacklist-bypass-sqli]]。
- 通用思路：先做正则/关键字检查再做归一化（小写、解码、去注释）的顺序错误会留下大小写/编码绕过空间；参考 [[web-generic-sqli-blind-filter-bypass-functions]]。
- 边界：`condition` 需能被拼接（JSON 解析失败或参数校验可能阻止）；SQL 关键字黑名单补全 `sleep` 或改为参数化后失效；非 MySQL 需替换时间盲注函数。

## 检测与防御

- **修复**：`FUN_SLEEP` 加 `Pattern.CASE_INSENSITIVE`；更根本的是字典接口 SQL 使用参数化与表/字段白名单，删除字符串拼接。
- **代码审计**：检查所有「过滤函数在归一化之前执行」的顺序问题，以及大小写不敏感的敏感词（sleep、benchmark、updatexml 等）。
- **检测**：`loadTreeData` 参数中出现 `SLEEP(`/`BENCHMARK(`（含大小写混合）、嵌套子查询 `SELECT(...SLEEP...)`；同一接口基线毫秒级响应突然出现数秒延迟；慢查询日志出现 `sleep`。
