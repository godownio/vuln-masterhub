---
id: web-java-component-jimureport-show-unauth-blacklist-boolean-sqli
title: JimuReport /jmreport/show 未授权布尔盲注：SQL 黑名单漏掉 ascii/having，params 渲染进动态 SQL（CVE-2023-42268 / CVE-2023-41543 同根因）
type: scenario
domain: web
path: web/java/component
technique: jimureport-show-unauth-incomplete-blacklist-boolean-blind
tags:
- sqli
- java
- jimureport
- jeecgboot
- boolean-blind
- blacklist-bypass
- unauth
- cve-2023-42268
- cve-2023-41543
cve:
- CVE-2023-42268
- CVE-2023-41543
severity: high
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
affected_versions: JeecgBoot 3.5.3（原文分析/复现版本，内置 JimuReport）
verification:
  verified_by: verifier-V1024
  verified_at: '2026-12-10T04:07:09+08:00'
  notes: 已对照原文与截图核对：图01 @PostMapping /show 取 id/params 调 jmReportDesignService.show，图02 show 实现解析 params→getDataById，图03 getDbSql 调用点 i.a 黑名单；黑名单串与原文一致（漏 ascii/having/substring/nullif 等），exp 1 having {ascii}=(nullif(ascii(substring((select database()),{place},1)),0) or 与原文一致；原文明确该路由无 token 校验且 CVE-2023-42268 与 CVE-2023-41543 均依赖此防护绕过，标题表述成立。affected_versions 按原文标题保留 JeecgBoot 3.5.3。dedup 除自匹配外 top 候选均为其它 JimuReport/JeecgBoot 端点不同根因，非同一链；未本机复跑。
url: /docs/web/java/component/web-java-component-jimureport-show-unauth-blacklist-boolean-sqli/
draft: false
kb_aliases:
- CVE-2023-42268
- CVE-2023-41543
- 积木报表 show 未授权注入
- jmreport show SQL 注入
- 黑名单漏 having ascii
- params 参数注入
---

## 一句话结论

JeecgBoot 内置 JimuReport 的 `POST /jeecg-boot/jmreport/show` 属于无需 token 校验的路由：请求 JSON 的 `id` 选中报表、`params` 作为查询参数渲染进报表动态 SQL 后执行。执行前的过滤器 `i.a(String)` 只按一份不完整的黑名单拦截关键词（漏掉 `ascii`、`having` 等），且先删注释再小写匹配，因此可以用 `1 'having {ascii}=(nullif (ascii (substring ((select database()), {place}, 1)), 0) or` 构造布尔盲注，逐字符读取数据库；CVE-2023-42268 与 CVE-2023-41543 均依赖这段防护的绕过。

## 原理

- **未授权入口**：`org.jeecg.modules.jmreport.desreport.a.a` 中 `@PostMapping("/show")` 的 `a(@RequestBody JSONObject)` 取 `id`、`params` 后调用 `jmReportDesignService.show(id, params, null)`；JeecgBoot 中有部分路由不做 token 校验，`/jmreport/show` 可直接访问。
- **数据流**：`show` 按 `id` 从 `reportDao.get(id)` 取出报表定义（`json_str`），解析 `params` JSON 后进入 `getDataById`；该方法对每个数据源（`JmReportDb`）调用 `getDbSql(reportDb, paramObject, paramJson, expList, groupField)` 组装 SQL。
- **动态 SQL 与过滤**：`getDbSql` 先 `getBaseSql(reportDb, paramObject)` 得到基础 SQL，随即调用 `i.a(var6)` 做安全检查；用户参数（`params`）会以字符串替换方式并入 SQL，因此参数值直接进入被检查的 SQL 文本。
- **黑名单内容**：`i.a` 使用 `" exec |peformance_schema|information_schema|extractvalue|updatexml|geohash|gtid_subset|gtid_subtract| insert | alter | delete | grant | update | drop | chr | mid | master | truncate | char | declare |user()|"` 拆分匹配，另用正则拦 `show\s+tables` 和 `user\s*\(`；匹配前先 `replaceAll("/\\*.*\\*/", "")` 删除块注释并转小写。
- **缺口**：黑名单没有 `ascii`、`having`、`substring`、`nullif` 等可构造布尔表达式的函数/关键字，也没有 `and/or`；因此可以把报表参数闭合后追加 `having` 条件，用 `ascii(substring((select database()),N,1))` 与某个值比较，依据返回数据/空结果做布尔盲注。
- **为什么是盲注**：报表接口按数据结果渲染，不直接回显 SQL 错误；用 `HAVING` 让查询在有/无满足条件的分组时返回不同行数（或空结果），即可做布尔 oracle。
- **修复**：文章给出的修复是升级积木报表版本并补全黑名单（把 `ascii`、`having` 等加入过滤）；根因仍是「黑名单枚举坏词」的负向防御。

## 触发条件

- 目标为 JeecgBoot 3.5.3（原文分析版本，内置 JimuReport），存在 `/jeecg-boot/jmreport/show` 路由。
- 该路由未被网关/拦截器额外鉴权；`id` 指向一个可从 JSON 参数动态生成查询条件的报表（演示/业务报表）。
- `params` 中的参数名能匹配报表模板（`jimu_report.json_str` 的参数/dbexps 配置）并被渲染进 SQL。
- 数据库为 MySQL/MariaDB（`ascii`、`substring`、`having` 语法依赖）。
- 响应能区分布尔真假（返回数据行数/空结果不同）。

## 利用步骤

1. 获取一个可用的报表 `id`（默认演示报表或可从其它接口枚举）。
2. 先发送合法 `params` 观察正常返回，确认参数被渲染进查询。
3. 在参数值中闭合原有引号，追加 `having` 布尔条件：`1 'having {ascii}=(nullif (ascii (substring ((select database()), {place}, 1)), 0) or`，逐位替换 `{ascii}`/`{place}`。
4. 根据响应行数变化判定真假，逐字符枚举 `database()`、表名、字段与数据。
5. 如 `having` 被后续版本补齐，可换其它未过滤函数/语法（黑名单修不全则仍有缺口）；修复版本应直接放弃该路径。

## PoC

```text
POST /jeecg-boot/jmreport/show HTTP/1.1
Host: target
Content-Type: application/json

{"id":"<报表ID>","params":{"<参数名>":"1 'having {ascii}=(nullif (ascii (substring ((select database()), {place}, 1)), 0) or"}}
```

关键注入片段（原文给出，`{ascii}` 为猜测的字符 ASCII 码、`{place}` 为字符位置）：

```sql
1 'having {ascii}=(nullif (ascii (substring ((select database()), {place}, 1)), 0) or
```

说明：参数名取决于目标报表的参数定义，原文未给出完整 HTTP 报文，投递位置需按报表模板调整；未在本机复现。

## 变体与关联

- 同组件其它注入面：`/jmreport/qurestSql` 的 `db_dyn_sql` 模板参数注入见 [[web-java-component-jimureport-qurestsql-dyndb-sql-injection]]；`queryFieldBySql` 走 FreeMarker/SSTI 与 SQL 混合面，见 [[web-java-component-jimureport-queryfieldbysql-time-blind-sqli]] 等。
- 未授权前置：如需鉴权，可配合 [[web-java-component-jimureport-token-interceptor-jmlink-auth-bypass]] 绕过 TokenInterceptor 后再打本接口。
- 黑名单绕过通用思路：等价函数/关键字替换（`ascii`、`substring`、`having`、`exists`、`current_user` 等），见 [[web-generic-sqli-blind-filter-bypass-functions]]。
- 边界：后续版本补全黑名单、开启 safeMode/数据源白名单、或接口被鉴权拦截时本链失效；非 MySQL 数据库需换等价语法。

## 检测与防御

- **代码侧**：`${}`/字符串替换渲染 SQL 改为参数化；报表参数只允许服务端定义的键与类型。
- **过滤**：不要用黑名单充当安全边界；对渲染后的最终 SQL 做语法解析/白名单校验。
- **升级与配置**：升级 JimuReport 到修复版本；开启 safeMode，限制平台数据源；对 `/jmreport/*` 统一鉴权。
- **检测**：`/jmreport/show` 的 `params` 中出现 `having`、`ascii`、`substring`、`nullif`、引号闭合；同一报表 ID 高频请求且返回行数在真假间变化；SQL 日志出现带 `having` 的报表查询。
