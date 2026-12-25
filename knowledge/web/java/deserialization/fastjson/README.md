# Fastjson

## 这层是什么

Fastjson AutoType、缓存与绕过。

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
| [APK 逆向复现 RSA+AES-GCM 加密登录：向 Fastjson 1.2.24 接口注入 JdbcRowSetImpl](web-java-deser-fastjson-apk-hybrid-rsa-aes-gcm-login.md) | verified | high | 2026-11-05 |
| [Fastjson 1.2.24 JdbcRowSetImpl JNDI 远程类构造器执行：注册 Spring MVC Controller 内存马（/malicious?cmd= 回显）](web-java-deser-fastjson-1224-jdbcrowset-jndi-spring-controller-memshell.md) | verified | high | 2026-11-16 |
| [Fastjson 1.2.24 TemplatesImpl 不出网利用：SupportNonPublicField 赋值私有 _bytecodes，DNSLog/静态 JS 写入回显并可转 Spring Controller 内存马](web-java-deser-fastjson-1224-templatesimpl-supportnonpublicfield-no-egress.md) | verified | high | 2026-11-14 |
| [Fastjson 1.2.47 类缓存绕过 AutoType：java.lang.Class 预置 JdbcRowSetImpl/BCEL/C3P0](web-java-deser-fastjson-1247-class-cache-bypass.md) | draft | high | 2026-11-04 |
| [Fastjson 1.2.47 缓存绕过 + C3P0 HexAsciiSerializedMap 投递 TemplatesImpl 字节码内存马](web-java-deser-fastjson-1247-c3p0-templatesimpl-memshell.md) | verified | high | 2026-11-10 |
| [Fastjson 1.2.47 缓存绕过 + SupportNonPublicField 直赋 TemplatesImpl 私有字段：Spring Controller registerMapping 注册 /shell 回显内存马（可改冰蝎）](web-java-deser-fastjson-1247-templatesimpl-springcontroller-memshell.md) | verified | high | 2026-11-14 |
| [Fastjson 1.2.68 AutoCloseable 期望类绕过：双 @type 触发任意文件读写与目录创建](web-java-deser-fastjson-1268-autocloseable-expectclass-file-rw.md) | draft | high | 2026-11-04 |
| [Fastjson 1.2.68 Throwable 期望类双 @type 绕过：AutoType 关闭时加载任意 Throwable 子类](web-java-deser-fastjson-1268-throwable-expectclass-bypass.md) | verified | high | 2026-11-17 |
| [Fastjson 1.2.68 期望类绕过 + $ref 自引用强制调 getter：JndiLocator 与 URLDataSource 打出 JNDI/SSRF](web-java-deser-fastjson-1268-expectclass-ref-getter-jndi-ssrf.md) | verified | medium | 2026-11-17 |
| [Fastjson 1.2.73-1.2.80 aspectjtools 任意文件读取：SourceTypeCollisionException 预热 + BasicCompilationUnit fileName 回显](web-java-deser-fastjson-1280-aspectjtools-file-read.md) | verified | medium | 2026-11-12 |
| [Fastjson 1.2.73-1.2.80 任意文件写入：ognl 与 xalan+dom4j 桥接 commons-io TeeInputStream/WriterOutputStream 写目标文件](web-java-deser-fastjson-1280-ognl-xalan-commonsio-file-write.md) | verified | medium | 2026-11-12 |
| [Fastjson 1.2.80 Exception 期望类 + 反序列化器缓存两段式绕过：Groovy/Jackson/IO 链](web-java-deser-fastjson-1280-exception-deserializer-cache-bypass.md) | draft | high | 2026-11-04 |
| [Fastjson 1.2.80 Throwable 思路缓存 OutputStream 类型：JSONGenerator 链 + MarshalOutputStream/InflaterOutputStream 触发目标流写入](web-java-deser-fastjson-1280-outputstream-cache-file-write.md) | verified | medium | 2026-11-08 |
| [Fastjson 1.2.80 在 Spring Boot/Tomcat 部署下的写类→类加载 RCE：从 /tmp 枚举 docbase，写 WEB-INF/classes，再由 @type 经 TomcatEmbeddedWebappClassLoader 触发加载](web-java-deser-fastjson-1280-springboot-tomcat-webresources-class-load-rce.md) | verified | medium | 2026-11-08 |
| [fastjson 1.2.83 file: 协议不出网加载本地 class RCE](web-java-deser-fastjson-file-protocol-no-egress-rce.md) | verified | high | 2026-11-04 |
| [fastjson 1.2.83 不出网 RCE：Tomcat 临时文件 fd + jar:file](web-java-deser-fastjson-fd-jar-no-egress-rce.md) | verified | high | 2026-11-04 |
| [fastjson 1.2.83 用 jar:http 种子拉取触发 /tmp/jar_cache fd 二次加载 RCE](web-java-deser-fastjson-jar-cache-fd-reload-rce.md) | verified | high | 2026-11-05 |
| [Fastjson 1.2.84 原生反序列化入口预热 autoType 缓存：JSONObject.readObject→SecureObjectInputStream.resolveClass 硬编码 SupportAutoType mask，把目标类 addMapping 进 TypeUtils.mappings 后 @type 直接命中缓存](web-java-deser-fastjson-1284-jsonobject-resolveclass-supportautotype-cache-write.md) | verified | high | 2026-12-25 |
| [fastjson AutoType 关闭时的资源探测类型名导致远程类加载 RCE](web-java-deser-fastjson-resource-probing-rce.md) | verified | high | 2026-11-04 |
| [fastjson autotype 无 RCE gadget 时的探测/外带：org.hsqldb.jdbc.pool.JDBCPooledDataSource 用 url 连接攻击者 HSQLDB 服务，${user.dir} 系统属性与明文凭据随请求外带（兼 SSRF）](web-java-deser-fastjson-jdbcpooleddatasource-hsqldb-url-exfil.md) | verified | high | 2026-11-18 |
| [Fastjson checkAutoType 类描述符绕过演进：1.2.25 L; → 1.2.42 LL;; → 1.2.43 [ → 1.2.44 修复](web-java-deser-fastjson-autotype-descriptor-bypass-evolution.md) | verified | high | 2026-11-08 |
| [Fastjson JdbcRowSetImpl 触发 JNDI 注入](jdbc-rowset.md) | draft | high | 2026-11-04 |
| [Fastjson JSONArray 作 SignedObject 二次反序列化桥：BAVE.readObject→JSONArray.toString→ASMSerializer 调 getObject，内层再借引用包裹过 Fastjson resolveClass 黑名单](web-java-deser-fastjson-jsonarray-signedobject-second-order-bridge.md) | verified | high | 2026-11-14 |
| [Fastjson parseObject 开启 AutoType：TemplatesImpl _bytecodes 在 batchUpdate 触发命令执行](web-java-deser-fastjson-templatesimpl-batchupdate-rce.md) | verified | high | 2026-11-06 |
| [fastjson WAF 拦截 @type 时在冒号后插入 0x08 退格脏字符：skipWhitespace 把 \b/\f 当空白造成解析差异](web-java-deser-fastjson-backspace-whitespace-waf-bypass.md) | verified | high | 2026-12-13 |
| [Fastjson WAF 绕过：\x 非 hex 字符与 Unicode 数字伪造 @type（GhostBits）](web-java-deser-fastjson-waf-ghostbits-escape.md) | draft | medium | 2026-11-04 |
| [Fastjson ≥1.2.49 原生反序列化桥被 JSONObject.readObject→resolveClass 的 checkAutoType 拦截：外层 Map 引用包裹（TC_REFERENCE）与静态 mappings 缓存绕过](web-java-deser-fastjson-1249-jsonobject-readobject-checkautotype-reference-bypass.md) | verified | high | 2026-11-13 |
| [Fastjson 不出网利用：BasicDataSource DriverClassName $$BCEL$$ + BCEL ClassLoader 动态加载字节码](web-java-deser-fastjson-basicdatasource-bcel-no-egress.md) | verified | high | 2026-11-13 |
| [Fastjson 不出网回显：BCEL ClassLoader + Tomcat/MyBatis 数据源加载回显类，Testcmd 头把命令输出写回响应](web-java-deser-fastjson-bcel-datasource-echo-testcmd.md) | verified | medium | 2026-11-14 |
| [Fastjson 任意文件写转 RCE：计划任务、JSP、JRE jar/classes、SPI 与 tomcat-docbase 落地点](web-java-deser-fastjson-file-write-to-rce.md) | draft | medium | 2026-11-04 |
| [Fastjson 加密参数入口：复用目标 AES 工具加密 payload 通过 Base64+AES 解密层](web-java-deser-fastjson-encrypted-param-aes-wrapper.md) | verified | high | 2026-11-05 |
| [Fastjson 实例化 MySQL 连接类连恶意服务端：allowLoadLocalInfile 触发 LOAD DATA LOCAL 任意文件读取](web-java-deser-fastjson-mysql-rogue-server-loadlocalinfile-file-read.md) | verified | high | 2026-12-13 |
| [Fastjson 有期望类时用 java.util.Currency 包装触发所有 getter](web-java-deser-fastjson-currency-getter-expected-class.md) | draft | medium | 2026-11-04 |
| [Fastjson 触发 C3P0 JndiRefConnectionPoolDataSource setter 链导致 JNDI 注入](web-java-deser-fastjson-c3p0-jndiref-jndi.md) | verified | high | 2026-11-05 |
| [Fastjson 触发 C3P0 userOverridesAsString 十六进制原生反序列化](web-java-deser-fastjson-c3p0-hex-useroverrides.md) | verified | high | 2026-11-05 |
| [Fastjson 触发 MySQL JDBC autoDeserialize：恶意 MySQL 服务端返回序列化对象 RCE](web-java-deser-fastjson-mysql-jdbc-autodeserialize.md) | draft | high | 2026-11-04 |
| [Fastjson 触发 PostgreSQL PgConnection socketFactory 加载远程 Spring XML 执行命令](web-java-deser-fastjson-postgres-pgconnection-xml-rce.md) | draft | high | 2026-11-04 |
| [Fastjson 识别与版本/依赖/期望类探测：解析指纹、AutoType 探测与 DNS 回显](web-java-deser-fastjson-recon-version-dependency-probe.md) | draft | medium | 2026-11-04 |
| [fastjson 读写任意文件 + leveldbjni 原生库指针劫持：BOMInputStream 逐字节枚举 /tmp 下 so 文件名，patch NativeBufferJNI_malloc 偏移写入 shellcode，触发 leveldb 重载执行](web-java-deser-fastjson-leveldbjni-native-lib-pointer-hijack-rce.md) | verified | high | 2026-11-16 |
| [Fastjson 高版本原生链被 resolveClass 黑名单封掉 BadAttributeValueExpException 后，改用 HashMap+HotSwappableTargetSource→XString.equals 触发 toString，并用 JSONArray 引用包裹穿过类名检查](web-java-deser-fastjson-xstring-hotswappable-tostring-waf-bypass.md) | verified | medium | 2026-11-09 |
| [Fastjson 黑名单覆盖不到的第三方 JNDI 工厂：MyBatis JndiDataSourceFactory / XBean JndiConverter / Shiro JndiObjectFactory](web-java-deser-fastjson-thirdparty-jndi-factory-blacklist-gap.md) | verified | high | 2026-11-17 |
| [FastJson1 1.2.83 原生反序列化 gadget：HashMap 键先入 TemplatesImpl，BadAttributeValueExpException(val=JSONArray) 经 JSONArray.toString/ASMSerializer 调 getOutputProperties 执行字节码](web-java-deser-fastjson-badattribute-jsonarray-templatesimpl-native-chain.md) | verified | high | 2026-12-10 |
| [Fastjson2 FNV-1a 哈希碰撞绕过 AutoType 白名单 RCE](web-java-deser-fastjson2-fnv-collision-autotype-bypass.md) | verified | high | 2026-11-04 |
| [Fastjson2 ObjectReaderSeeAlso 开启 AutoType 后回退 loadClass RCE](web-java-deser-fastjson2-seealso-fallback-loadclass-rce.md) | verified | high | 2026-11-04 |
| [Fastjson2 序列化触发 getter RCE：TemplatesImpl 直用与 ≥2.0.27 双代理黑名单绕过](web-java-deserialization-fastjson2-serialize-getter-templates-proxy-bypass.md) | verified | high | 2026-11-05 |
| [Fastjson2 默认 accept 哈希的 FNV-1a z3 预映像碰撞：任意前缀 jar:http 绕过 AutoType RCE](web-java-deser-fastjson2-fnv-z3-preimage-collision-rce.md) | draft | high | 2026-11-05 |
| [JFinal CMS 未授权 API 的 version/method/p 三参分发：version 选 Logic 类、method 经反射 invokeMethod 调方法、p 直接进 fastjson parseObject（CVE-2024-53477）](web-java-deser-fastjson-jfinalcms-api-version-method-dispatch-sink.md) | verified | medium | 2026-11-09 |
| [jshERP 通用列表 search JSON 参数经 StringUtil.getInfo 进入 JSONObject.parseObject：Fastjson 1.2.55 反序列化入口定位与 DNS/JDBC 利用](web-java-deser-fastjson-jsherp-search-parseobject-entry.md) | verified | high | 2026-11-12 |
| [MetaCRM download.jsp AES 十六进制参数包裹的 Fastjson JdbcRowSetImpl JNDI RCE](web-java-deser-fastjson-crm-download-jsp-aes-jdbcrowset-jndi.md) | verified | high | 2026-11-07 |
| [SSRF 拉取的可控 JSON 作为 Fastjson 解析入口：回调校验接口的响应体触发 JDBC autoDeserialize 链 RCE](web-java-deser-fastjson-ssrf-callback-body-parse-jdbc-rce.md) | verified | high | 2026-12-10 |
| [UEditor config.json 成为 fastjson 反序列化入口：后台任意文件写覆盖该配置，访问 /ueditor 即触发 parseObject](web-java-deser-fastjson-ueditor-config-json-file-sink.md) | verified | high | 2026-11-08 |
| [云网OA /setup/updateUiSetup 未授权 uiSetup 参数 parseObject：fastjson 1.2.37 JdbcRowSetImpl JNDI RCE](web-java-deser-fastjson-cloudweb-updateuisetup-jdbcrowset-jndi.md) | verified | high | 2026-11-12 |
| [入口只用 JSON.parse 时 getter 调用受限：用 $ref 的 JSONPath 解析或把 JSONObject 当 key 走 toString，强行触发任意 getter](web-java-deser-fastjson-parse-getter-bypass-ref-jsonobject-key.md) | verified | medium | 2026-11-09 |
| [开源商城后台地区同步接口：url 拉取的响应体直入 fastjson 1.2.78，用两次 SSRF 响应完成两段式 groovy 链投毒与恶意 jar 加载 RCE](web-java-deser-fastjson-ssrf-response-groovy-two-stage-cache.md) | verified | high | 2026-12-12 |
| [汉王e脸通 fastjson 1.2.46 反序列化：addVisitDeviceAppointmentInfoTest 的 parseObject 触发 JdbcRowSetImpl JNDI](web-java-deser-fastjson-hanvon-addappointment-jdbcrowset-jndi.md) | verified | medium | 2026-11-07 |
| [高版本 Fastjson 内置 InetAddress 解析实现 DNS 探测：Inet4Address/Inet6Address 与畸形 InetSocketAddress](web-java-deser-fastjson-inetaddress-dns-probe-malformed.md) | verified | high | 2026-11-05 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
