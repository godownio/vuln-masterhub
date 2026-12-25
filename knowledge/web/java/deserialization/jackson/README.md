# Jackson

## 这层是什么

Jackson 多态反序列化与 gadget。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [Jackson + SignedObject 二次反序列化绕过 resolveClass 黑名单（TemplatesImpl 短链）](web-java-deserialization-jackson-signedobject-getobject-short-chain.md) | verified | high | 2026-11-05 |
| [Jackson 2.6–2.8 多态反序列化 CVE-2017-7525：enableDefaultTyping 实例化 TemplatesImpl，SetterlessProperty 调 getOutputProperties 加载字节码 RCE](web-java-deser-jackson-cve-2017-7525-templatesimpl-setterless-rce.md) | verified | high | 2026-11-13 |
| [Jackson 2.7–2.9 多态反序列化 CVE-2017-17485：@type 实例化 ClassPathXmlApplicationContext 加载远程 XML，SpEL](web-java-deser-jackson-cve-2017-17485-classpathxmlapplicationcontext-spel-rce.md) | verified | high | 2026-11-13 |
| [Jackson 2.x–2.9.9 多态反序列化 JDOM XSLTransformer：String 构造器当作 XSL 样式表 systemId，XSLT 编译期 XXE 读取任意文件并 FTP 外带（CVE-2019-12814）](web-java-deser-jackson-jdom-xsltransformer-xxe.md) | verified | high | 2026-12-09 |
| [Jackson enableDefaultTyping 反序列化 javax.swing.JEditorPane 触发 setPage 发起 SSRF](web-java-deser-jackson-jeditorpane-setpage-ssrf.md) | verified | high | 2026-11-22 |
| [Jackson POJONode#toString 触发 getter 原理与 BAVA 入口链：处理 BaseJsonNode.writeReplace 后打 TemplatesImpl](web-java-deser-jackson-pojonode-bava-writereplace-templatesimpl.md) | verified | high | 2026-11-14 |
| [Jackson 原生反序列化链：JsonNode/POJONode toString 触发 TemplatesImpl#getOutputProperties 加载字节码 RCE（2.18.0 仍可用）](jackson-native-deserialization-getter-tostring-templates-rce.md) | verified | high | 2026-11-08 |
| [Jackson 多态反序列化到 Logback JNDIConnectionSource：getConnection getter 触发 JNDI lookup](web-java-deser-jackson-logback-jndiconnectionsource-lookup.md) | verified | medium | 2026-11-12 |
| [Jackson 自定义 deObject 的 @type 任意实例化 + 递归反射赋值：改写 SecurityCheck.safe/treeMap 进入原生反序列化分支 RCE](web-java-deser-jackson-deobject-type-reflection-field-injection.md) | verified | high | 2026-11-11 |
| [Jackson-databind CVE-2020-36180：commons-dbcp2 DriverAdapterCPDS 的 getPooledConnection getter 触发 H2 JDBC INIT/RUNSCRIPT，CREATE ALIAS 命令执行](web-java-deser-jackson-cve-2020-36180-dbcp2-driveradaptercpds-h2-init-runscript.md) | verified | medium | 2026-11-18 |
| [Jackson-databind CVE-2020-36186：tomcat dbcp PerUserPoolDataSource/SharedPoolDataSource 黑名单绕过，setDataSourceName 经 testCPDS 触发 JNDI lookup RCE](web-java-deser-jackson-cve-2020-36186-tomcat-dbcp-peruserpooldatasource-jndi.md) | verified | high | 2026-11-17 |
| [Jackson-databind CVE-2020-36189：newrelic 内嵌 logback DriverManagerConnectionSource 的 getConnection 用可控 url 建 JDBC 连接，jdbc:h2 INIT RUNSCRIPT 实现 SSRF 与 RCE](web-java-deser-jackson-cve-2020-36189-newrelic-logback-drivermanagerconnectionsource-jdbc.md) | verified | high | 2026-11-17 |
| [Jackson-databind CVE-2020-8840：xbean-reflect JndiConverter 的 asText 经 AbstractConverter 触发 JNDI lookup](web-java-deser-jackson-cve-2020-8840-xbean-jndiconverter-jndi.md) | verified | high | 2026-12-14 |
| [Jackson-databind issue #2670 黑名单绕过：openjpa 子类 WASRegistryManagedRuntime 的 setRegistryName 注入 JNDI，触发 getTransactionManager lookup](web-java-deser-jackson-openjpa-wasregistrymanagedruntime-jndi-blacklist-bypass.md) | verified | high | 2026-12-14 |
| [Jackson-databind 多态反序列化第三方 JNDI bean 黑名单绕过：JNDIConnectionPool（CVE-2020-14060/14062）与 JndiRealmFactory（CVE-2020-14195）的 setter→getter→lookup 链](web-java-deser-jackson-jndiconnectionpool-jndirealmfactory-cve-2020-14060-14062-14195.md) | verified | high | 2026-11-21 |
| [Jackson-databind 黑名单绕过两则：com.nqadmin.rowset.JdbcRowSetImpl 与 org.arrah.framework.rdbms.UpdatableJdbcRowsetImpl 的 setDataSourceName+setAutoCommit→connect JNDI 注入 RCE](web-java-deserialization-jackson-thirdparty-jdbcrowsetimpl-jndi-blacklist-bypass.md) | verified | high | 2026-11-21 |
| [Jackson-databind 黑名单绕过两则：com.pastdev JndiConfiguration 构造器 lookup 与 AnterosDBCPDataSource 的 healthCheckRegistry/metricRegistry setter lookup](web-java-deser-jackson-blacklist-bypass-jndiconfiguration-anterosdbcp.md) | verified | high | 2026-11-21 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
