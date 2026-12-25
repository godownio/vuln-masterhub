---
id: web-generic-sqli-mrcms-daoengine-deletebyids-ids-concat
title: MRCMS DaoEngine.deleteByIds 将 ids 直接拼接进 delete 语句：后台各删除功能点通用 SQL 注入
type: scenario
domain: web
path: web/generic/sqli
technique: mrcms-daoengine-deletebyids-sqli
tags:
- web
- sqli
- java
- jdbc
- mrcms
- cms
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1178
  verified_at: '2026-12-13T18:11:20+08:00'
  notes: 已对照原文与关键截图核对 DaoEngine.deleteByIds直接append ids ChipController的rid参数 /admin/chip/delete路由 sqlmap GTID_SUBSET与BENCHMARK命中1157请求 均与卡片一致 原文未声明受影响区间 未设置version 无source字段
url: /docs/web/generic/sqli/web-generic-sqli-mrcms-daoengine-deletebyids-ids-concat/
draft: false
kb_aliases:
- MRCMS SQL 注入
- mushroom deleteByIds 注入
- DaoEngine.deleteByIds
- /admin/chip/delete.do 注入
- rid 参数 SQL 注入
---

## 一句话结论

MRCMS（mushroom）3.1.2 的 `DaoEngine.deleteByIds(Class<?> clzz, String ids)` 用 `StringBuilder` 把 `ids` 原样 `append` 进 `delete from <表> where <主键> in(<ids>)`，再交给 JDBC 执行；所有把用户输入作为第二个参数传入该方法的后台删除功能点（如 `ChipController` 的 `/admin/chip/delete` 的 `rid`）都存在 SQL 注入，sqlmap 可直接打出报错/时间盲注。

## 原理

- 项目未引入 ORM/参数化封装，DAO 层是原生 JDBC/JdbcTemplate 拼接 SQL；表名、前缀、主键来自实体元数据（`map.getTableName()`、`map.getPrimaryKey()`），只有 `ids` 来自调用方，但这部分直接 `append(ids)`，没有预编译占位符或类型约束。
- 该方法是一个“通用删除封装”，多个 Controller 把 `@RequestParam` 收到的删除 ID 直接传进来（如碎片管理 `ChipController.delete(@RequestParam("rid") String rid)` → `commonDao.deleteByIds(Chip.class, rid)`）；因此漏洞面随调用点扩散，任一调用点参数可控即可注入。
- SQL 形如 `delete from <prefix><table> where <pk> in(<ids>)`，注入点位于 `in(` 内部，构造如 `178) AND GTID_SUBSET(...)-- -` 即可闭合括号并追加条件；MySQL 报错（GTID_SUBSET）与时间盲注（BENCHMARK）均可用。
- 由于是 DELETE 语句，优先用报错/时间盲注/堆叠判断，避免布尔逻辑误删数据；实际利用中以确认注入并回显数据为目标时需结合其他 SELECT 注入点或盲注技术。

## 触发条件

- 目标为 MRCMS/mushroom 3.1.2（审计版本；未见其他版本差异说明）。
- 攻击者能访问后台删除接口并已登录（实验室默认 admin/1；实战需有效后台会话或接口未授权）。
- 删除功能点把用户可控参数传到 `deleteByIds` 的 `ids`。

## 利用步骤

1. 源码审计：全局搜索 `append(`，定位 `org.marker.mushroom.dao.DaoEngine` 的 `deleteByIds`，确认 `sql.append("delete from ").append(prefix)...append(" where ")...append(" in(").append(ids).append(")")`。
2. 查看调用点，选一个参数可控的功能（例：碎片管理 `/admin/chip/delete`，参数 `rid`）。
3. 登录后台、抓取删除请求，或直接按路由构造参数。
4. 用 sqlmap 验证：报错注入与时间盲注均可命中，确认 DBMS 类型。
5. 进一步利用（读数据/权限）需结合注入类型与数据库权限；DELETE 场景注意不要破坏业务数据。

## PoC

```http
POST /mrcms/admin/chip/delete.do?rid=178 HTTP/1.1
Host: 127.0.0.1:8080
Cookie: <后台会话>
```

```bash
# sqlmap 确认（报错 + 时间盲注）
sqlmap -u "http://127.0.0.1:8080/mrcms/admin/chip/delete.do?rid=178" --batch
```

实测输出（MySQL >= 5.6，1157 个请求）：报文示例 `rid=178) AND GTID_SUBSET(CONCAT(0x71...),1)-- -` 命中 error-based；`rid=178) AND 1195=BENCHMARK(5000000,MD5(0x6a...))-- -` 命中 time-based blind。

## 变体与关联

- 变体：任何调用 `deleteByIds` 且第二个参数可控的功能点（不同业务 Controller）都是同一 sink，逐个测试即可扩展。
- 关联：其他 Java CMS 的 `append`/字符串拼接 SQL 注入（`web/generic/sqli` 下同类卡）；若目标使用 JdbcTemplate 但表名可控，还可能叠加标识符注入。
- 边界：后台鉴权、Java 类型转换（若参数被强制转成数值）会收窄或阻断注入；DELETE 语句的数据破坏性使盲注利用需谨慎。

## 检测与防御

- 统一改为 `PreparedStatement`/`?` 占位符，`in` 子句按 ID 数量动态生成占位符；禁止把字符串拼进 SQL。
- 对批量删除接口做 ID 格式白名单（纯数字/逗号分隔）与越权校验；最小化后台账号权限。
- 检测：审计 `append(`/`+` 拼接 SQL 的 DAO；运行期监控后台删除接口参数中出现 `)`、`--`、`BENCHMARK`、`GTID_SUBSET` 等特征。
