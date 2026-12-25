---
id: web-generic-sqli-service-layer-table-sqlxt-concat-injection
title: Service 层直接拼接 SQL 的注入：表名 defkey、条件 username 与整段 SQL 片段 sqlXT 全部字符串拼接，sqlmap 时间盲注确认
type: scenario
domain: web
path: web/generic/sqli
technique: service-layer-table-sqlxt-concat-sqli
tags:
- java
- sqli
- service-layer
- string-concat
- sqlmap
- code-audit
- time-based-blind
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V945
  verified_at: '2026-11-18T02:53:22+08:00'
  notes: 已对照原文与关键截图(33-36、29、32)核对：getHaveDoneTaskDataList 取 defkey → WorkFlowService.getHavedonePage 中 tableName=WorkFlowUtil.getTableNameByDefkey(defkey)、ASSIGNEE_='username'、d.KEY_='defkey'、sql+sqlXT、Db.paginate 全部字符串拼接，与图35一致；图36 sqlmap 以 defkey time-based blind 确认并枚举 oasys 等库。修正一句话结论：controller 实际传入的 defkey 可控，username 来自 ShiroKit.getUsername()、sqlXT 为 null，故'任意参数可注入'改为'可控参数(本例 defkey)可注入'。与 oasys MyBatis ${} 卡为不同 sink，判重成立。
url: /docs/web/generic/sqli/web-generic-sqli-service-layer-table-sqlxt-concat-injection/
draft: false
kb_aliases:
- Service 层 SQL 注入
- 表名拼接注入
- sqlXT 拼接注入
- getHavedonePage 注入
- 分页方法拼接 SQL
- 项目不在 Mapper 里写 SQL 的审计
---

## 一句话结论

当项目的分页查询没有走 DAO/Mapper 的参数化，而是在 Service 层把表名（由用户参数 defkey 经工具类映射得到）、条件值 username/defkey 与整段 SQL 片段参数 sqlXT 全部用字符串拼接后交给执行器（`Db.paginate`），Controller 传入的可控参数（本例为 GET 参数 defkey）就能注入 SQL 文本：用单引号闭合即可时间盲注拖库，本例 sqlmap 以 defkey 参数确认了 MySQL 时间盲注并枚举数据库。

## 原理

- 典型代码形态：Service 方法 `getHavedonePage(pnum, psize, defkey, username, sqlXT)` 中先 `tableName = WorkFlowUtil.getTableByNameByDefkey(defkey)`，再拼 `"FROM " + tableName + " ... t.ASSIGNEE_='" + username + "' ... d.KEY_ = '" + defkey + "'"`，最后 `sql = sql + sqlXT` 并把整段 `sql` 交给 `Db.paginate(...)` 执行。
- 表名、SQL 关键字片段这类位置无法用 JDBC 占位符绑定，一旦来源是请求参数就注定拼接；`username`/`defkey` 位于引号内，单引号即可闭合；`sqlXT` 直接追加到语句尾部，可注入任意 SQL 片段（UNION、子查询、ORDER BY 等）。
- 这类代码常被"业务逻辑"掩盖：SQL 不在 Mapper XML/DAO 里，审计时容易漏；定位依赖从 Controller 的接口字段（如 wfservice）找到接口定义，再全局搜索 `implements` 或同名方法到 Service 实现类，阅读方法体内的字符串拼接。
- `Db.paginate(select, sql)` 之类封装只负责取分页结果，不改变拼接事实；即使底层连接使用预编译，SQL 结构已经被用户输入改写。
- 本例用 time-based blind 验证：defkey 闭合后接 `AND (SELECT ... SLEEP(5) ...)`，sqlmap 识别出 MySQL >= 5.0.12 时间盲注并检索出库名列表。

## 触发条件

- 存在使用该 Service 分页方法的 HTTP 接口，且 defkey/username/sqlXT 中至少一个来自请求参数（示例中为 GET 参数）。
- 攻击者能访问该接口（有低权限账号或接口未鉴权）。
- 数据库支持 SLEEP（MySQL）或有其它可观测注入效果（报错、布尔、带外）。

## 利用步骤

1. 审计：Controller 方法接收 defkey/username 等参数后调用业务接口（如 wfservice.getHavedonePage），跟进接口定义并全局搜索实现类，在 Service 实现中找到拼接 SQL 的方法。
2. 手工确认：给 defkey 加单引号并接 `AND SLEEP(5)`，观察响应延迟；username 位于另一处引号内同样可测。
3. sqlmap 确认：以带 cookie/参数的真实请求为模板，`--level/--risk` 提高后自动识别 time-based blind，`--dbs --current-db` 枚举。
4. 扩大：若 sqlXT 参与拼接且可控，尝试在尾部追加 `UNION SELECT`/子查询直接取数据，或借表名参数读取其它表。

## PoC

```text
# 抽象请求形态（参数名来自代码，实际路由以目标为准）
GET /<分页接口>?pageNum=1&pageSize=10&defkey=1<注入>&username=<注入>&sqlXT=<片段>
```

```sql
-- defkey 语境（单引号内闭合，sqlmap 实际生成的 time-based payload 形态）
defkey=1 AND (SELECT 7748 FROM (SELECT(SLEEP(5)))ywlj) AND 'rDUM'='rDUM'
```

```bash
sqlmap -r request.txt -p defkey --dbms=mysql --technique=T --dbs
```

## 变体与关联

- 变体：表名参数（defkey 选表）本身可被利用做任意表读取或绕过只查当前表的限制；sqlXT 这类"传 SQL 片段"的参数在报表/工作流/分页模块中常见。
- 关联：[[web-generic-sqli-java-jdbc-statement-login-concat-multi-dao]]——DAO 层 Statement 拼接与登录绕过，本卡是 Service 层业务查询拼接。
- 关联：[[web-generic-sqli-oasys-mybatis-dollar-notice-address-injection]]——同一系统体系里 MyBatis `${}` 的另一类 sink，可与本卡对照审计。
- 关联：[[code-analysis-source-audit-java-preparedstatement-misuse-in-like-orderby]]——预编译使用边界，解释为何表名/片段拼接无法靠预编译防护。
- 限制：参数经过白名单或强类型转换（如表名枚举校验）时失效；只允许固定表名映射时表名不可注入，但 defkey/username/sqlXT 的文本拼接仍需单独判断。

## 检测与防御

- 防御：查询条件用参数化绑定；表名、列名、排序字段改用服务端枚举白名单映射，不接受调用方传入的表名/片段；禁止 `sqlXT` 这类"透传 SQL 片段"的参数设计。
- 防御：把 SQL 集中到 DAO/Mapper 层统一审计，Service 层禁止拼接 SQL；代码评审/SAST 规则覆盖 `"FROM " +`、`+ sqlXT`、`executeQuery/ paginate` 拼接形态。
- 检测：数据库慢查询/审计日志中出现带 `SLEEP(`、`SELECT ... FROM (SELECT` 嵌套的语句；应用日志出现 SQL 语法错误（单引号未闭合）；WAF/数据库审计命中 `UNION SELECT`、`information_schema` 异常访问。
- 检测：sqlmap 类工具的 time-based 特征——同一参数短时间多次请求且响应时间稳定接近固定延迟。
