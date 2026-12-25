# JNDI 注入

## 这层是什么

JNDI/LDAP/RMI 注入与高版本绕过。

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
| [Apache CXF JMS JndiHelper 未校验 java.naming.provider.url：可控 JNDI 环境经 LDAP 反序列化 RCE（CVE-2025-48913）](web-java-jndi-cxf-jms-jndihelper-provider-url-rce.md) | verified | medium | 2026-11-05 |
| [Apache Solr admin/cores 的 indexInfo 参数写入日志触发 Log4j2 JNDI 注入 RCE（CVE-2021-44228）](web-java-deserialization-jndi-solr-cores-indexinfo-log4j2-rce.md) | verified | high | 2026-11-12 |
| [BAVE 被禁时的 Jackson 触发链：Hashtable 哈希碰撞 + XString.equals→POJONode.toString→LdapAttribute→LDAP javaSerializedData 二次反序列化](web-java-deser-xstring-pojonode-ldapattribute-javaserializeddata.md) | verified | high | 2026-11-10 |
| [Databricks JDBC 驱动 krbJAASFile 远程 JAAS 配置注入：JndiLoginModule 触发二次 JNDI lookup（CVE-2024-49194）](web-java-deserialization-jndi-databricks-jdbc-krbjaasfile-jndi.md) | verified | high | 2026-11-06 |
| [Druid Kafka sampler 未授权 + kafka-clients sasl.jaas.config JNDI 注入（CVE-2023-25194）](web-java-deserialization-jndi-druid-kafka-sasl-jaas-jndi.md) | verified | high | 2026-11-11 |
| [fastjson JSONArray 作原生反序列化 getter 桥触发 LdapAttribute.getAttributeDefinition：BAVE.val 一步打到 LDAP JNDI，无需动态代理链](web-java-deser-fastjson-jsonarray-ldapattribute-getter-jndi.md) | verified | medium | 2026-12-12 |
| [HikariCP HikariDataSource.getConnection getter 触发 JNDI：HikariPool 初始化按 dataSourceJNDI 执行 InitialContext.lookup](web-java-deser-hikari-datasource-getconnection-jndi.md) | verified | high | 2026-11-15 |
| [HikariCP 双原语：HikariConfig.setMetricRegistry(String) 触发 JNDI lookup，HikariJNDIFactory 把 Reference 属性转成 JDBC 连接](web-java-deserialization-jndi-hikaricp-metricregistry-hikarijndifactory.md) | verified | high | 2026-11-11 |
| [Java 17 Oracle JDBC RowSet 反序列化触发 RMI JNDI：POJONode+EventListenerList+动态代理包装 OracleCachedRowSet](web-java-deserialization-jndi-oracle-rowset-jdk17-pojo-proxy-rmi.md) | verified | high | 2026-11-07 |
| [JDK 1.4 无 PriorityQueue/TemplatesImpl 的 CB1 变体：HashMap→TreeMap.equals→BeanComparator 触发 LdapAttribute.getAttributeDefinition LDAP JNDI（old system）](web-java-deser-jdk14-hashmap-treemap-beancomparator-ldapattribute-jndi.md) | verified | medium | 2026-11-18 |
| [JDK 8u191 LDAP JNDI javaSerializedData 反序列化通道：Obj.decodeObject 直接 readObject，配合本地 gadget 链 RCE](web-java-deserialization-jndi-ldap-javaserializeddata-deser.md) | verified | high | 2026-11-13 |
| [JDK 高版本 JNDI 绕过：Tomcat ResourceFactory 本地工厂链到 BasicDataSourceFactory JDBC 反序列化](web-java-deserialization-jndi-tomcat-resourcefactory-jdbc-bypass.md) | verified | high | 2026-11-05 |
| [JDK17 JNDI 两段式链：LDAP javaSerializedData 反序列化工具类建目录 + RMI MemoryUserDatabaseFactory 覆盖 FreeMarker 模板触发 SSTI](web-java-deser-jndi-jdk17-ldap-dir-create-rmi-memoryuserdatabase-ftl-ssti.md) | verified | medium | 2026-12-10 |
| [JDK17 原生反序列化 Hashtable/TextAndMnemonic 触发 fastjson2 JSONArray.toString：用 JdkDynamicAopProxy 代理 RowSetInternal 稳定调用 OracleCachedRowSet.getConnection 打 RMI JNDI](web-java-deser-fastjson2-jsonarray-jdkaopproxy-oracle-rowset-jndi.md) | verified | high | 2026-12-11 |
| [JNDI lookup 用 dns:// 协议做无服务器探测：DNSLog 确认注入点后再上 RMI/LDAP，避免暴露攻击服务器 IP](web-java-deser-jndi-dns-protocol-lookup-probe.md) | verified | high | 2026-11-14 |
| [JNDI 一次 Reference 跑完全部 RMI Bypass：RegistryContextFactory 的 URL 数组逐个 lookup，配合异常类型与 DNSLog 自动探测 RMI 反序列化链](web-java-deserialization-jndi-registrycontextfactory-multi-url-bypass-fuzz.md) | verified | medium | 2026-11-16 |
| [JNDI 恶意类定位 Web 根：TCCL.getResource("").getPath() 取 webroot 后 HTTP 外带，配合 cmd 头执行与 CertUtil -decode 在 Windows 火绒环境落地 JSP](web-java-deserialization-jndi-malicious-class-tccl-webroot-exfil.md) | verified | medium | 2026-11-15 |
| [JNDI 本地工厂 DruidDataSourceFactory 的 initConnectionSqls 任意 SQL 通道：Derby SQLJ.INSTALL_JAR 装远程 jar 并 CALL 存储过程执行](web-java-deser-jndi-druid-initconnectionsqls-derby-jar-rce.md) | verified | medium | 2026-12-10 |
| [JNDI 本地工厂 GenericNamingResourcesFactory 任意 String setter：SystemConfiguration 改系统属性救不回 trustURLCodebase，改走 c3p0 setUserOverridesAsString 反序列化](web-java-deser-jndi-genericnamingresources-setter-systemprops-c3p0.md) | verified | high | 2026-12-10 |
| [JNDI 本地工厂 Tomcat DBCP2 PerUserPoolDataSourceFactory：getNewInstance 对 RefAddr 的 byte[] 调 ObjectInputStream，注入 CC6 原生链 RCE](web-java-deserialization-jndi-tomcat-dbcp2-peruserpooldatasourcefactory-deserialize-rce.md) | verified | high | 2026-12-13 |
| [JNDI 远程类加载注入 Tomcat Filter 内存马（单类 defineClass + StandardContext 注册）](web-java-deserialization-jndi-tomcat-filter-memshell.md) | verified | high | 2026-11-05 |
| [JNDI 高版本本地工厂 commons-dbcp2 BasicDataSourceFactory：Reference 属性转 JDBC 连接触发 H2 INIT 编译执行](web-java-deser-jndi-dbcp2-basicdatasource-h2-init.md) | verified | high | 2026-12-10 |
| [JNDI 高版本本地工厂 MemoryUserDatabaseFactory：pathname 读远端 XML 解析（XXE）并回写为 jsp，配合 EL 表达式绕过 Tomcat 的实体编码](web-java-deserialization-jndi-tomcat-memoryuserdatabasefactory-pathname-write.md) | verified | medium | 2026-11-09 |
| [JNDI 高版本载荷投递 Spring Interceptor 内存马（BeanFactory+ELProcessor 改造）](web-java-deserialization-jndi-spring-interceptor-memshell-elprocessor.md) | verified | high | 2026-11-16 |
| [Jython 2.7.2 反序列化同一触发链的 JNDI 终端：PyMethod 代理 → com.ziclix.python.sql.connect.Lookup#__call__ 把首参传入 InitialContext.lookup](web-java-deser-jython-pymethod-proxy-lookup-jndi.md) | verified | high | 2026-11-11 |
| [LDAP JNDI 高版本绕过：javaNamingReference 本地工厂 + Tomcat DataSourceFactory 触发 H2 INIT RCE](web-java-deserialization-jndi-ldap-local-factory-h2-init-rce.md) | verified | high | 2026-11-05 |
| [LdapAttribute.getAttributeDefinition 作反序列化 JNDI sink：TemplatesImpl 被禁时经 ReflectionFactory 免构造器实例化触发远程类加载](web-java-deser-jndi-ldapattribute-getattributedefinition-sink.md) | verified | high | 2026-11-08 |
| [Log4j 2.15.0-rc1 绕过：开启 lookups 后利用 URI 空格触发 URISyntaxException 跳过 JNDI 白名单](web-java-deserialization-jndi-log4j2-rc1-lookups-urisyntaxexception-bypass.md) | verified | high | 2026-11-13 |
| [Log4j2 登录参数触发 JNDI 注入并反弹 Shell](web-java-deserialization-jndi-log4j2-login-rce.md) | verified | high | 2026-11-04 |
| [Log4Shell WAF 绕过：利用 JNDI LDAP URL 解析差异省略端口/中括号包裹/省略 host，默认回落 389 逃过 ip:port 与主机名规则](web-java-deserialization-jndi-log4shell-ldap-url-parse-waf-bypass.md) | verified | medium | 2026-11-16 |
| [Log4Shell（CVE-2021-44228）：消息 Lookup 触发 JNDI 与嵌套 Lookup 混淆绕过](web-java-deserialization-jndi-log4shell-lookup-obfuscation-bypass.md) | verified | high | 2026-11-15 |
| [MemoryUserDatabaseFactory 写文件前先造目录：Linux 下 catalina.base 伪协议路径需 getter 触发 mkdirs](web-java-deser-memoryuserdatabasefactory-catalinabase-dir-create-write.md) | verified | medium | 2026-11-13 |
| [nGrinder 未授权监控接口 ip 参数注入 JMXServiceURL 的 /jndi/ 路径：RMIConnector 经 InitialContext.lookup 触发 JNDI RCE](web-java-deser-jndi-ngrinder-monitor-jmx-url.md) | verified | medium | 2026-11-12 |
| [RMIConnector.connect 的 JNDI 分支：JMXServiceURL urlPath 以 /jndi/ 开头触发 findRMIServerJNDI → InitialContext.lookup](web-java-deser-rmiconnector-jndi-findrmiserverjndi.md) | verified | medium | 2026-11-10 |
| [search 入口的 JNDI 注入：searchBase 用分隔符拆成复合名逼出 c_lookup，恶意 LDAP 借 javaSerializedData 反序列化](web-java-deser-jndi-search-entry-composite-name-javaserializeddata.md) | verified | high | 2026-12-13 |
| [SolarWinds Web Help Desk AjaxProxy JSON-RPC 未授权调用导致 JNDI 注入 RCE（CVE-2025-40551 链）](web-java-deserialization-jndi-solarwinds-whd-ajaxproxy-rpc-rce.md) | verified | high | 2026-11-05 |
| [Symphony v3.6.3 文章类型参数触发 Log4j2 2.13.2 JNDI RCE：type 非整型进 WARN 日志，/post?type=${jndi:...}&tags=1](web-java-framework-symphony-article-type-log4j2-jndi-rce.md) | verified | high | 2026-11-11 |
| [TemplatesImpl 被禁后换 getter：BeanComparator 比较 OracleCachedRowSet#getConnection 把反序列化转成 JNDI](web-java-deser-beancomparator-oraclecachedrowset-getconnection-jndi.md) | verified | medium | 2026-11-13 |
| [Tomcat 8.5.79+ 删掉 forceString 不等于安全：BeanFactory 仍按 RefAddr 名反射调用 setter，用 c3p0 setUserOverridesAsString 再接 readObject](web-java-deserialization-jndi-tomcat-beanfactory-setter-forcestring-removed.md) | verified | medium | 2026-11-08 |
| [Tomcat BeanFactory forceString 单参方法 gadget 选型：ELProcessor/GroovyShell/GroovyClassLoader/XStream/SnakeYAML/MVEL ShellSession/Beanshell](web-java-deserialization-jndi-tomcat-beanfactory-gadget-catalog.md) | verified | high | 2026-11-16 |
| [WebLogic MessageDestinationObjectFactory 本地工厂：Reference 的 jndiName 被 lookupMessageDestination 直接 InitialContext.lookup（JNDI 二次注入 gadget）](web-java-deserialization-jndi-weblogic-messagedestinationobjectfactory-local-lookup.md) | verified | high | 2026-11-10 |
| [低版本 JNDI RMI/LDAP 远程 codebase 类加载 RCE（Reference + 静态初始化块）](web-java-deserialization-jndi-low-version-rmi-ldap-remote-codebase.md) | verified | high | 2026-11-06 |
| [只过滤 Reference 的 factory 白名单没用：Tomcat ResourceFactory/LookupFactory 会按 factory 属性再加载任意本地工厂（含 GenericNamingResourcesFactory 覆盖系统属性）](web-java-deserialization-jndi-tomcat-resourcefactory-factory-refaddr-second-injection.md) | verified | medium | 2026-11-08 |
| [用友 BIP SprMonitorServlet 原生反序列化触发 JNDI](web-java-deserialization-jndi-ufida-sprmonitorservlet.md) | verified | medium | 2026-11-04 |
| [自定义 hashCode 触发 JNDI：HashMap 反序列化重建时调 key.hashCode()，进入类内的 InitialContext.lookup](web-java-deser-custom-hashcode-gadget-jndi-lookup.md) | verified | high | 2026-12-13 |
| [飞趣BBS resetPass 硬编码 DES 密钥构造 Log4j2 JNDI 注入：key 解密为 username 进入 logger.error](web-java-deserialization-jndi-feiqu-bbs-resetpass-des-key-log4j2.md) | verified | medium | 2026-11-15 |
| [飞趣CMS 注册昵称与个人主页昵称进入 logger.info 触发 Log4j2 JNDI 注入（DNSLOG 回显）](web-java-deserialization-jndi-feiqu-cms-nickname-log4j2-jndi.md) | verified | medium | 2026-11-15 |
| [高版本 JDK JNDI 绕过：本地 BeanFactory + ELProcessor 执行命令](web-java-deserialization-jndi-high-version-beanfactory-el.md) | verified | high | 2026-11-05 |
| [高版本 JNDI 绕过：c3p0 JavaBeanObjectFactory 的 REF_PROPS_KEY 与 userOverridesAsString 反序列化](web-java-deserialization-jndi-high-version-c3p0-javabeanobjectfactory.md) | verified | high | 2026-11-05 |
| [高版本 JNDI 绕过：DruidDataSourceFactory 本地工厂解析 Reference 属性触发 H2 INIT RCE](web-java-deserialization-jndi-druid-datasource-factory-h2-init.md) | verified | high | 2026-11-07 |
| [高版本 JNDI 绕过：Tomcat BeanFactory + Batik JSVGCanvas 解析 SVG 脚本加载远程 Jar（SVG-Handler-Class）](web-java-deserialization-jndi-batik-jsvgcanvas-beanfactory-svg-jar.md) | verified | high | 2026-11-07 |
| [高版本 JNDI 绕过：ViburDBCPObjectFactory 本地工厂把 Reference 属性转成 JDBC 连接](web-java-deserialization-jndi-viburdbcp-objectfactory-jdbc.md) | verified | high | 2026-11-06 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
