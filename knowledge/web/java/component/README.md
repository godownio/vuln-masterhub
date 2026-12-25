# Java 组件

## 这层是什么

WebLogic、Tomcat、Confluence、Jenkins 等组件漏洞。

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

- [WebLogic](weblogic/README.md) —— WebLogic 反序列化、T3/IIOP 与历史漏洞。
- [Tomcat](tomcat/README.md) —— Tomcat 漏洞、Session 与文件处理。
- [Confluence](confluence/README.md) —— Confluence OGNL/模板注入与历史漏洞。

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [ActiveMQ Fileserver PUT/MOVE 任意文件写入：search 提取 activemq.home 后将 JSP 移入 webapps 致 RCE（CVE-2016-3088）](web-java-component-activemq-fileserver-put-move-webshell.md) | verified | high | 2026-11-08 |
| [ActiveMQ Jolokia HTTP Discovery 二级 URI 绕过 vm 黑名单致 RCE（CVE-2026-40466）](web-java-component-activemq-jolokia-http-discovery-second-stage-vm-bypass.md) | verified | high | 2026-11-05 |
| [ActiveMQ Jolokia 认证后任意文件写入：LoggerContextAdminMBean / FlightRecorderMXBean 写 JSP Webshell（CVE-2022-41678）](web-java-component-activemq-jolokia-arbitrary-file-write-cve-2022-41678.md) | verified | high | 2026-11-11 |
| [ActiveMQ Jolokia 默认放行 Broker exec：addNetworkConnector 的 vm brokerConfig 加载远程 Spring XML RCE（CVE-2026-34197）](web-java-component-activemq-jolokia-networkconnector-xbean-rce.md) | verified | high | 2026-11-05 |
| [Adobe ColdFusion CVE-2018-4939：Flex 集成 RMI 服务未授权暴露 DataServicesCFProxy（cfassembler/default），count() 的 Object[] 参数反序列化 rome-cf.jar 的 ROME gadget 实现 RCE](web-java-component-coldfusion-cve-2018-4939-flex-rmi-dataservicescfproxy-rome-deser-rce.md) | verified | high | 2026-12-20 |
| [Adobe ColdFusion CVE-2023-26360：cfclient 请求的 _metadata.classname 模板编译未授权任意文件读取与 RCE](web-java-component-coldfusion-cve-2023-26360-cfclient-template-rce.md) | verified | high | 2026-11-12 |
| [AJ-Report 分号路径参数绕过 TokenFilter：;swagger-ui 混入 getRequestURI 白名单后仍路由到受保护接口](web-java-component-aj-report-semicolon-swagger-path-param-auth-bypass.md) | verified | high | 2026-11-09 |
| [AJ-Report 前台 ScriptEngine.eval RCE：/dataSetParam/verification 的 validationRules 与 /dataSet/testTransform 的 transformScript 直接执行 JS（1.4.0/1.4.1）](web-java-component-aj-report-scriptengine-eval-rce.md) | verified | high | 2026-11-08 |
| [AJ-Report 数据源测试连接任意 jdbcUrl：恶意 MySQL 服务端 LOAD DATA LOCAL INFILE 读取服务端文件](web-java-component-aj-report-datasource-testconnection-jdbc-local-infile-read.md) | verified | high | 2026-11-05 |
| [AJ-Report 默认 JWT 密钥与固定 Share-Token 密钥伪造：自签 admin 令牌 + reportCode=/ 绕过登录缓存](web-java-component-aj-report-default-jwt-sharetoken-forgery.md) | verified | high | 2026-11-09 |
| [Allegra AttachmentGlobalAction#download 任意文件读取：fileName 未过滤读 GeneralSettings.properties 取 JWT 签名密钥（CVE-2024-22507）](web-java-component-allegra-download-attachment-filename-traversal-jwt-key.md) | verified | high | 2026-11-11 |
| [Allegra branding!uploadFile 任意文件上传：uploadedFileName 与 fileToReplace 可控，路径/后缀不限（CVE-2024-22510）](web-java-component-allegra-branding-uploadfile-path-traversal.md) | verified | high | 2026-11-11 |
| [Allegra importFromAllegraFormat zipslip：ZipEntry.getName 未校验，解压穿越任意写文件（CVE-2024-22504）](web-java-component-allegra-import-allegra-format-zipslip.md) | verified | medium | 2026-11-11 |
| [Apache Archiva CVE-2022-40308：WebDAV /repository 路径穿越任意文件读取（..//../ 绕过 Jetty 归一化，读用户 log 取账号与加密口令）](web-java-component-archiva-cve-2022-40308-webdav-repository-fileread.md) | verified | high | 2026-11-15 |
| [Apache Archiva CVE-2022-40309：REST deleteProject 的 projectId 注入穿越符删除任意目录（如根 data 目录）](web-java-component-archiva-cve-2022-40309-deleteproject-directory-traversal.md) | verified | high | 2026-11-15 |
| [Apache Axis 1 AdminService 未授权部署 WSDD 注册 freemarker.template.utility.Execute 为 java:RPC 服务：exec(List) 把 arg0 交给 Runtime.exec 执行任意命令](web-java-component-axis14-adminservice-freemarker-execute-rce.md) | verified | high | 2026-12-15 |
| [Apache Commons Configuration 2.4~2.7 变量插值默认 lookup 注入：script 前缀经脚本引擎执行命令（CVE-2022-33980）](web-java-component-commons-configuration-cve-2022-33980-interpolator-lookup-rce.md) | verified | high | 2026-11-15 |
| [Apache Commons Text CVE-2022-42889：黑名单拦截 script/dns/url/file 后用 base64Decoder 嵌套还原表达式执行](web-java-component-commons-text-cve-2022-42889-base64decoder-filter-bypass.md) | verified | high | 2026-11-14 |
| [Apache DolphinScheduler Switch 任务条件 ScriptEngine.eval RCE：CVE-2023-49299 与 CVE-2024-23320 变量替换引号闭合绕过](web-java-component-dolphinscheduler-switch-scriptengine-eval-rce.md) | verified | high | 2026-11-11 |
| [Apache Druid CVE-2021-25646：空属性名 "" 覆盖 @JacksonInject 注入 JavaScriptConfig，JavaScriptDimFilter 执行任意 JS/RCE](web-java-component-druid-cve-2021-25646-jacksoninject-empty-property-javascript-filter-rce.md) | verified | medium | 2026-11-18 |
| [Apache Druid LoadData sampler 的 HTTP inputSource 接受 file:// uris 任意文件读取（CVE-2021-36749）](web-java-component-druid-loaddata-sampler-http-uris-file-read.md) | verified | high | 2026-11-14 |
| [Apache Flink Dashboard 未授权 Jar 上传与任务提交 RCE：Add New 上传恶意 jar 后 Submit 以 flink 用户执行](web-java-component-flink-dashboard-unauth-jar-upload-rce.md) | verified | medium | 2026-11-17 |
| [Apache Hertzbeat /api/monitor/detect 用户可控 JMX url 注入：JMXServiceURL 的 /stub/ Base64 段经 RMIConnector 客户端原生反序列化执行 CommonsBeanutils 链（CVE-2024-45505）](web-java-component-hertzbeat-jmx-url-stub-deserialization-rce.md) | verified | high | 2026-12-12 |
| [Apache Hertzbeat <=1.7.1 后台自定义监控模板 H2 JDBC URL 注入 RCE](web-java-component-hertzbeat-h2-jdbc-url-bypass-rce.md) | verified | high | 2026-11-05 |
| [Apache HertzBeat SSH 采集 script 命令注入（CVE-2024-45505）：后台模板或被改模板可在被监控主机执行任意命令，1.6.1 用命令黑名单缓解](web-java-component-hertzbeat-cve-2024-45505-ssh-script-command-injection.md) | verified | high | 2026-12-13 |
| [Apache Hertzbeat 监控类型 YAML 定义接口 SnakeYAML 反序列化：关键字黑名单（ScriptEngineManager/URLClassLoader）被 ClassPathXmlApplicationContext 远程 XML 标签绕过（CVE-2024-42323）](web-java-component-hertzbeat-snakeyaml-define-classpathxml-rce.md) | verified | high | 2026-12-12 |
| [Apache HertzBeat 通知模板 Freemarker 注入（CVE-2024-41151）：后台编辑模板用 Execute 类实例执行命令，告警通知触发渲染](web-java-component-hertzbeat-cve-2024-41151-notice-template-freemarker-ssti.md) | verified | high | 2026-12-13 |
| [Apache HttpClient 凭据提供者按 ANY_HOST 预置凭据 + 认证方案由服务器响应决定：外连到攻击者服务器即被 Basic 挑战套出明文凭据](web-java-component-apache-httpclient-credential-provider-anyscope-basic-leak.md) | verified | high | 2026-11-17 |
| [Apache Ignite 客户端配置注入：IgniteReflectionFactory 构造 JdbcDataSource，H2 INIT 触发 JS 执行](web-java-component-apache-ignite-client-config-jdbc-h2-init-rce.md) | verified | medium | 2026-12-13 |
| [Apache InLong < 1.12.0 JDBC 反序列化：括号式 host-info URL 绕过 MySQLSensitiveUrlUtils 的 ? 参数黑名单](web-java-component-inlong-cve-2024-26579-jdbc-parenthesis-url-bypass.md) | verified | high | 2026-11-09 |
| [Apache Jackrabbit RMI /rmi 端点反序列化 SimpleCredentials.attributes：CB1 链无认证 RCE（CVE-2023-37895）](web-java-component-jackrabbit-rmi-simplecredentials-cb1-rce.md) | verified | high | 2026-11-13 |
| [Apache Kafka Client SASL/OAUTHBEARER 可控 token.endpoint.url=file:// 任意文件读取（JWT 校验报错回显）与 SSRF（CVE-2025-27817）](web-java-component-kafka-client-oauthbearer-token-endpoint-url-file-read.md) | verified | high | 2026-11-08 |
| [Apache Karaf Jolokia JMX 默认口令访问：org.apache.karaf:name=root,type=instance MBean 的 createInstance 把 javaOpts 拼入启动命令，startInstance 触发命令注入 RCE](web-java-component-karaf-jolokia-instance-mbean-javaopts-command-injection.md) | verified | high | 2026-12-17 |
| [Apache Karaf Web Console 默认口令 + OSGi Bundle 上传：BundleActivator.start() 直接命令执行](web-java-component-karaf-webconsole-default-login-bundle-upload-rce.md) | verified | high | 2026-11-07 |
| [Apache Kylin 4.0.0 诊断下载 project 路径变量命令注入（CVE-2021-45456）：净化副本做校验、原始值拼进 diag.sh](web-java-component-apache-kylin-cve-2021-45456-diag-project-command-injection.md) | verified | high | 2026-11-14 |
| [Apache Kylin kylin.engine.spark-cmd 配置直接控制 spark-submit 命令（CVE-2022-43396，24697 修复绕过）](web-java-component-apache-kylin-cve-2022-43396-spark-cmd-command-injection.md) | verified | high | 2026-11-14 |
| [Apache Kylin 配置重写 spark-conf 值注入（CVE-2022-24697）：单引号闭合 --conf 参数执行命令](web-java-component-apache-kylin-cve-2022-24697-config-override-spark-conf-injection.md) | verified | high | 2026-11-14 |
| [Apache NiFi 未启用认证 + ExecuteProcess 处理器：在 UI/API 建流执行系统命令，再用 LogMessage+listQueue 取回回显](web-java-component-nifi-unauth-executeprocess-rce.md) | verified | medium | 2026-11-09 |
| [Apache OFBiz CacheFilter 精确 URI 检查绕过：路径矩阵参数 /control/xmlrpc/;/ 躲开 </serializable 安检，叠加 requirePasswordChange=Y 预认证复活 XML-RPC 反序列化](web-java-component-ofbiz-cachefilter-matrix-uri-xmlrpc-bypass.md) | verified | high | 2026-11-12 |
| [Apache OFBiz CVE-2020-9496：/webtools/control/xmlrpc 的 serializable 标签反序列化与 Tomcat lastServicedRequest 回显](web-java-component-ofbiz-cve-2020-9496-xmlrpc-serializable-echo.md) | verified | high | 2026-11-17 |
| [Apache OFBiz CVE-2021-26295：SafeObjectInputStream 白名单 java.* 放行 java.rmi、JRMPClient 反连二次反序列化与 Tomcat lastServicedRequest 回显](web-java-component-ofbiz-cve-2021-26295-java-rmi-whitelist-bypass-jrmp-echo.md) | verified | high | 2026-11-17 |
| [Apache OFBiz CVE-2021-29200：白名单 java..* 未转义匹配 javax + resolveClass 返回 null 不中断递归，RMIConnectionImpl_Stub 绕过 26295 修复作 JRMPClient](web-java-component-ofbiz-cve-2021-29200-null-return-javax-regex-bypass.md) | verified | medium | 2026-11-17 |
| [Apache OFBiz CVE-2023-49070：/webtools/control/xmlrpc 预认证 XML-RPC 反序列化 RCE（ysoserial 需 JDK11 生成 payload）](web-java-component-ofbiz-cve-2023-49070-xmlrpc-deserialization-preauth-rce.md) | verified | high | 2026-11-08 |
| [Apache OFBiz CVE-2023-51467 getJSONuiLabelArray 未授权 SSRF 与任意配置文件读取：requiredLabels 键名直达 UtilProperties URL 解析](web-java-component-ofbiz-cve-2023-51467-getjsonuilabelarray-ssrf-lfr.md) | verified | high | 2026-11-12 |
| [Apache OFBiz CVE-2023-51467：ProgramExport 鉴权绕过（requirePasswordChange=Y）+ groovyProgram Groovy 表达式 RCE](web-java-component-ofbiz-cve-2023-51467-programexport-auth-bypass-groovy-rce.md) | verified | high | 2026-11-08 |
| [Apache OFBiz CVE-2024-25065：LoginWorker.hasBasePermission 用未规范化的 contextPath 查 Webapp 失败后默认放行，低权限账号可登录并越权访问 webtools](web-java-component-ofbiz-cve-2024-25065-loginworker-contextpath-auth-bypass.md) | verified | high | 2026-11-11 |
| [Apache OFBiz CVE-2024-32113：ControlFilter 路径遍历/分号参数绕过，未授权访问 ProgramExport 触发 Groovy RCE](web-java-component-ofbiz-cve-2024-32113-controlfilter-traversal-programexport-rce.md) | verified | high | 2026-11-09 |
| [Apache OFBiz CVE-2024-45195：未授权视图覆盖到达 ViewDataFile，远程 XML 数据文件定义驱动 DataFile 写入任意路径（可落 JSP webshell）](web-java-component-ofbiz-cve-2024-45195-viewdatafile-unauth-arbitrary-file-write.md) | verified | medium | 2026-12-13 |
| [Apache OFBiz CVE-2024-45507：screen 的 decorator-screen location 取自可控请求参数，远程加载屏幕 XML 并以 ${groovy:...} action 表达式执行命令](web-java-component-ofbiz-cve-2024-45507-remote-screen-decorator-location-groovy-rce.md) | verified | high | 2026-12-13 |
| [Apache OFBiz RequestHandler 视图覆盖鉴权不一致：按 requestUri 鉴权、按 overrideViewUri 渲染，main/受保护视图 未授权直达（CVE-2024-38856/45195）](web-java-component-ofbiz-requesthandler-overrideviewuri-auth-mismatch.md) | verified | high | 2026-12-13 |
| [Apache POI xlsx 自定义 XML 映射触发外部 schema 加载（CVE-2019-12415）：xsd:redefine 指向任意地址](web-java-component-poi-xlsx-cve-2019-12415-schema-redirect.md) | verified | medium | 2026-11-08 |
| [Apache POI ≤3.10-FINAL xlsx 盲 XXE（CVE-2014-3529）：[Content_Types].xml 注入外部 DTD，WorkbookFactory.create 解析外带文件](web-java-component-poi-xlsx-cve-2014-3529-content-types-xxe.md) | verified | high | 2026-11-21 |
| [Apache POI ≤3.13 xlsx 盲 XXE（CVE-2016-5000）：替换 xl/worksheets/sheet1.xml 注入外部 DTD，XLSX2CSV 事件模型解析外带文件内容](web-java-component-poi-xlsx-cve-2016-5000-sheet1-xml-xxe-xlsx2csv.md) | verified | high | 2026-12-22 |
| [Apache Solr 1.3–4.x 的 /update XXE：POST XML 用 <!DOCTYPE x [<!ENTITY xx SYSTEM "/etc/passwd">]> 把本地文件读进文档字段（CVE-2012-6612/CVE-2013-6407/CVE-2013-6408）](web-java-component-solr-update-xml-xxe-old-version.md) | verified | medium | 2026-12-15 |
| [Apache Solr Config API 启用 VelocityResponseWriter：wt=velocity 模板注入执行命令](web-java-component-solr-velocityresponsewriter-config-rce.md) | verified | high | 2026-11-07 |
| [Apache Solr CVE-2013-6397：wt=xslt&tr= 路径穿越加载服务器上的 XSLT，经 XSLT 响应写入实现 RCE（需可上传 XSL 文件到指定目录）](web-java-component-solr-cve-2013-6397-xslt-path-traversal-rce.md) | verified | low | 2026-12-15 |
| [Apache Solr CVE-2017-12629：xmlparser XXE 调内部 Config API 添加 RunExecutableListener 实现 RCE](web-java-component-solr-cve-2017-12629-xxe-runexecutablelistener-rce.md) | verified | high | 2026-11-05 |
| [Apache Solr CVE-2017-3163：ReplicationHandler command=filecontent 文件名路径穿越任意文件读取](web-java-component-solr-cve-2017-3163-replication-filecontent-path-traversal.md) | verified | high | 2026-11-17 |
| [Apache Solr CVE-2017-3164：ReplicationHandler command=fetchindex 的 masterUrl 任意地址 SSRF](web-java-component-solr-cve-2017-3164-replication-fetchindex-masterurl-ssrf.md) | verified | high | 2026-11-17 |
| [Apache Solr CVE-2019-0192：Config API set-property 改 jmx.serviceUrl 指向攻击者 RMI——JNDI bind 触发反序列化（JRMPListener+ROME/Jdk7u21）或暴露 JMX 用 mjet 部署恶意 MBean](web-java-component-solr-cve-2019-0192-jmx-serviceurl-jndi-deserialization.md) | verified | medium | 2026-12-15 |
| [Apache Solr CVE-2019-0193 补充：三种 dataSource 利用方式——URLDataSource 回显（需出网）/ ContentStreamDataSource 回显（免出网、低版本不可用）/ JdbcDataSource+JdbcRowSetImpl JNDI，连同 debug=true 与完整调用链](web-java-component-solr-cve-2019-0193-datasource-variants-contentstream-jdbcrowset.md) | verified | medium | 2026-12-15 |
| [Apache Solr CVE-2019-0193：DataImportHandler 请求参数 dataConfig 携带 script transformer 执行 Java 代码 RCE](web-java-component-solr-cve-2019-0193-dataimport-dataconfig-script-transformer-rce.md) | verified | medium | 2026-11-17 |
| [Apache Solr CVE-2019-12409：Linux 版 solr.in.sh 默认 ENABLE_REMOTE_JMX_OPTS="true" 在 18983 暴露无认证 JMX/RMI，msf java_jmx_server 经 MLet 加载远程 JAR 获得 Meterpreter（8.1.1/8.2.0）](web-java-component-solr-cve-2019-12409-remote-jmx-mlet-rce.md) | verified | high | 2026-12-13 |
| [Apache Solr CVE-2020-13957：Configset UPLOAD 上传篡改配置集，建集合时启用 Velocity 模板 RCE](web-java-component-solr-cve-2020-13957-configset-upload-velocity-rce.md) | verified | medium | 2026-11-17 |
| [Apache Solr CVE-2021-44548 DataImportHandler show-config UNC 路径：config 参数强制 Windows 主机出站 SMB 请求泄露 NTLM 哈希](web-java-component-solr-cve-2021-44548-dataimport-unc-smb-ntlm-leak.md) | verified | medium | 2026-11-16 |
| [Apache Solr CVE-2024-45216 认证绕过：URL 以 :/admin/info/key 结尾 + SolrAuth/SolrAuthV2 头强制走 PKI 插件，冒号截断使鉴权后缀与路由前缀分离](web-java-component-solr-cve-2024-45216-pki-path-ending-auth-bypass.md) | verified | high | 2026-12-13 |
| [Apache Solr DataImportHandler dataConfig XXE：FTP OOB 外带读取文件与目录](web-java-component-solr-dataimport-dataconfig-xxe-ftp-oob.md) | verified | high | 2026-11-12 |
| [Apache Solr DumpRequestHandler stream.url=file:// 任意文件读取（CVE-2024-45216 认证绕过路径）](web-java-component-solr-dumprequesthandler-file-read.md) | verified | medium | 2026-11-07 |
| [Apache Solr 全版本任意文件读取：Config API 开 enableRemoteStreaming 后经 debug/dump 的 stream.url 读文件](web-java-component-solr-remote-streaming-debug-dump-file-read.md) | verified | medium | 2026-11-17 |
| [Apache Spark CVE-2023-32007：ACL 开启时 doAs 参数进入 getUnixGroups 的 bash -c 拼接命令注入](web-java-component-spark-cve-2023-32007-doas-acl-bash-c-injection.md) | verified | high | 2026-11-09 |
| [Apache Syncope REST 连接器 testScript 认证后 RCE](web-java-component-syncope-connector-script-rce.md) | verified | high | 2026-11-04 |
| [Apache Tika 1.6–1.13（及集成 Solr 5.0.0–5.5.4 / 6.0.0–6.6.1 / 7.0.0–7.0.1）CVE-2016-6809：jmatio 解析 MATLAB 文件时对 MLJavaObject（mxOPAQUE_CLASS，type 17）内嵌 Java 序列化流做 ObjectInputStream 反序列化 → RCE](web-java-component-apache-tika-cve-2016-6809-jmatio-matlab-mljavaobject-deserialization.md) | verified | medium | 2026-12-21 |
| [Apache Tika Server < 1.18 命令注入（CVE-2018-1335）：X-Tika-OCR* 请求头经 processHeaderConfig 反射调用 setter 写入 TesseractOCRConfig，doOCR 用 ProcessBuilder 拼接 TesseractPath 程序名执行命令](web-java-component-apache-tika-cve-2018-1335-x-tika-ocr-header-processbuilder.md) | verified | high | 2026-12-17 |
| [Apache Unomi CVE-2020-13942：/context.json 的 propertyName 未命中硬编码分支即按 OGNL 求值，getDeclaredMethods + Method.invoke 绕过 OGNL 3.2.14 黑名单执行命令](web-java-component-unomi-cve-2020-13942-ognl-propertycondition-reflection.md) | verified | high | 2026-11-16 |
| [Apereo CAS 4.1.7~4.2.X execution 反序列化：webflow 加密/签名密钥已知时构造 JWS 状态，c3p0 远程类加载执行命令](web-java-component-apereo-cas42-execution-jws-c3p0-remote-class-rce.md) | verified | high | 2026-12-14 |
| [Apereo CAS 4.1.x execution 参数反序列化 RCE：EncryptedTranscoder AES+GZIP 解包后 readObject，CommonsCollections4 执行命令并支持回显](web-java-component-apereo-cas41-execution-encryptedtranscoder-deserialization-echo.md) | verified | high | 2026-11-21 |
| [Apereo CAS 4.x execution 版本指纹与 padding oracle 伪造：未知 Encryption 密钥时逐块构造任意序列化 payload 触发 readObject](web-java-component-apereo-cas4-execution-padding-oracle-version-forgery.md) | verified | high | 2026-11-22 |
| [Apereo CAS 5.3.16 默认口令 + /status/heapdump 泄露 flow execution 加密/签名密钥 → 伪造 execution 参数执行命令](web-java-component-apereo-cas-heapdump-flow-execution-key-forgery.md) | verified | medium | 2026-11-10 |
| [Atlassian Crowd CVE-2019-11580 源码级利用：pdkinstall 的 PdkInstallFilter 在 /admin/uploadplugin.action 收 POST multipart，file_ 开头文件项经 extractJar→pluginInstaller.install 装载；curl 默认 multipart/form-data 解析为空需 Content-Type: multipart/mixed](web-java-component-crowd-cve-2019-11580-pdkinstall-filter-extractjar-multipart-mixed.md) | verified | high | 2026-12-15 |
| [Atlassian Crowd pdkinstall 开发插件未授权安装导致 RCE（CVE-2019-11580）](web-java-component-crowd-cve-2019-11580-pdkinstall-plugin-rce.md) | verified | high | 2026-11-14 |
| [Atlassian Crowd 凭 crowd.properties 应用凭据调用 REST usermanagement 创建并激活账号](web-java-component-crowd-properties-rest-usermanagement-create-user.md) | verified | high | 2026-12-14 |
| [Axis 1.4 AdminService 未授权部署默认类 org.apache.axis.client.ServiceFactory：getService 的 context.lookup 触发 JNDI 注入执行任意类](web-java-component-axis14-adminservice-servicefactory-jndi-lookup.md) | verified | high | 2026-11-22 |
| [Axis 1.4 AdminService 部署 WebService 暴露应用 classpath 类方法写文件：配 XXE SSRF 打通内网 Admin 端口落 JSP Webshell](web-java-component-axis14-adminservice-deploy-classpath-method-file-write.md) | verified | medium | 2026-11-16 |
| [Axis2 listServices 未授权枚举出业务 FileUploader 上传接口：WSDL 读出 documento(base64)/ruta/nombre 参数，单条 GET 写 JSP webshell](web-java-component-axis2-list-services-fileuploader-wsdl-upload-webshell.md) | verified | high | 2026-12-15 |
| [Axis2 弱口令后台利用遗留服务 config/download 的 url+path 参数写入 JSP webshell](web-java-component-axis2-admin-config-download-write-shell.md) | verified | medium | 2026-11-17 |
| [Bitbucket Data Center CVE-2019-3397：迁移工具导入 tar 条目未规范化，../ 穿越写入 Git hook 并按条目 mode 置执行位 RCE](web-java-component-bitbucket-cve-2019-3397-migration-tar-slip-git-hook-rce.md) | verified | high | 2026-12-14 |
| [Bitbucket Server/Data Center CVE-2022-36804：/archive 端点 path 参数注入 git archive 的 --remote/--exec 执行命令](web-java-component-bitbucket-cve-2022-36804-archive-git-exec.md) | verified | high | 2026-11-14 |
| [Bitbucket Server/Data Center CVE-2022-43781：用户名藏 NUL 字节注入 GIT_EXTERNAL_DIFF 环境变量，git diff 时执行命令](web-java-component-bitbucket-cve-2022-43781-username-env-null-byte-git-diff-rce.md) | verified | high | 2026-11-15 |
| [clickhouse-jdbc localFile + 堆叠 INSERT FROM INFILE：恶意 ClickHouse 服务端读取应用服务器任意文件](web-java-component-clickhouse-jdbc-localfile-stacked-infile-read.md) | verified | high | 2026-11-09 |
| [ColdFusion RMI 服务（默认 1099 端口）不校验对象类型致反序列化（CVE-2017-11283 / CVE-2017-11284）：用自带 lib/js.jar 的 Mozilla Rhino gadget 链，serialVersionUID 不一致时用 javassist 改 ScriptableObject/IdScriptableObject 字节码补显式 UID 对齐](web-java-component-coldfusion-rmi-1099-cve-2017-11283-11284-rhino-deser.md) | verified | medium | 2026-12-21 |
| [Connector/J 本地文件读取的版本差异矩阵：8.0.x 用 # 注释与参数名 URL 编码压过应用追加的 allowLoadLocalInfile=false，5.1.x 用 &x= 且仅值可编码，8.0.22+ 还多出 allowLoadLocalInfileInPath](web-java-component-jdbc-mysql-param-injection-version-bypass-local-infile-read.md) | verified | high | 2026-11-14 |
| [CVE-2019-0227：Apache Axis 1.4 默认 StockQuoteService.jws 过期域名+跟随重定向 SSRF 伪装 localhost 调 AdminService 落 JSP 后门 RCE](web-java-component-cve-2019-0227-axis14-stockquoteservice-redirect-ssrf-adminservice-rce.md) | verified | high | 2026-12-16 |
| [CVE-2021-21985 vCenter ProxygenController 未授权反射调用：MethodInvokingFactoryBean/MethodInvoker 走 InitialContext.doLookup RMI 远程加载 getshell](web-java-component-vcenter-cve-2021-21985-proxy-methodinvoker-jndi-rce.md) | verified | high | 2026-11-17 |
| [CVE-2021-21985 vCenter 回显链：loadVmodlPackages 让 SpringContextLoader 解析攻击者 XML 触发 SpEL，结果经 systemProperties 读取；data URL 可不出网](web-java-component-vcenter-cve-2021-21985-vmodcontext-spel-echo.md) | verified | high | 2026-11-17 |
| [CVE-2022-22954 VMware Workspace ONE Access catalog-portal：deviceUid/deviceType 进入异常参数，经 errorObj 渲染 customError.ftl 的 errorObj?eval 触发 Freemarker SSTI RCE](web-java-component-vmware-workspace-one-cve-2022-22954-freemarker-errorobj-eval-ssti.md) | verified | high | 2026-11-15 |
| [CVE-2023-52251 Kafka UI GROOVY_SCRIPT 消息过滤未沙箱执行 Groovy：q 参数直接 ProcessBuilder 执行命令（v0.7.1，修复 0.7.2）](web-java-component-kafka-ui-groovy-script-filter-rce.md) | verified | high | 2026-11-08 |
| [CVE-2024-23897 读取行数差异：未授权 who-am-i/help 仅回显 1-2 行，Overall/Read + multiValued 命令（connect-node）可全量读取](web-java-component-jenkins-cve-2024-23897-args4j-line-limit-multivalued.md) | verified | high | 2026-11-12 |
| [CVE-2024-37704 MySQL Connector/J 8.0.x：setBlob/setBinaryStream 文本编码双重转义 5C/27，GBK 宽字节下前导字节吃掉 5C 导致引号逃逸 SQL 注入](web-java-component-mysql-connector-j-cve-2024-37704-setblob-gbk-wide-byte-sqli.md) | verified | high | 2026-11-08 |
| [CVE-2025-48734 Commons BeanUtils 枚举 declaringClass 属性遍历：经 ClassLoader 改写 Tomcat AccessLogValve 写 JSP](web-java-component-commons-beanutils-cve-2025-48734-declaringclass-webshell.md) | verified | high | 2026-11-07 |
| [DataEase /api/plugin/update 插件包更新：zip 内 plugin.json 可控 dsType + 覆盖已安装插件 jar，插件类静态初始化块直接执行任意代码](web-java-component-dataease-plugin-update-zip-malicious-plugin-rce.md) | verified | medium | 2026-11-09 |
| [DataEase <1.18.15 / <2.3.0 MySQL 数据源 JDBC 黑名单 URL 编码绕过（CVE-2024-23328）：allowLoadLocalInfile 编码键名后经恶意 MySQL 服务端读服务器文件](web-java-component-dataease-cve-2024-23328-jdbc-url-encoded-blacklist-bypass-local-infile-read.md) | verified | high | 2026-11-12 |
| [DataEase CommunityTokenFilter 校验失败后未在 catch 中断（fail-open）+ 伪造 uid=1 JWT 的鉴权绕过](web-java-component-dataease-communitytokenfilter-catch-no-return-auth-bypass.md) | verified | high | 2026-11-08 |
| [DataEase CVE-2024-31441：ClickHouse 数据源额外参数 localFile=true，SQL 数据集堆叠 INFILE 读取服务器文件](web-java-component-dataease-cve-2024-31441-clickhouse-localfile-file-read.md) | verified | high | 2026-11-09 |
| [DataEase 数据源 extraParams 校验：黑名单随请求下发（illegalParameters）导致校验可被清空，配合 autoDeserialize 打通 JDBC 反序列化](web-java-component-dataease-illegalparameters-client-blacklist-jdbc-autodeserialize.md) | verified | medium | 2026-11-09 |
| [DataEase 数据源 JDBC RCE：type 选 Oracle 绕过 H2 黑名单，JSON 覆盖 driver/jdbcUrl](web-java-component-dataease-json-driver-override-jdbc-rce.md) | verified | high | 2026-11-05 |
| [DataGear /dataSet/resolveSql 把 SQL 语句当 FreeMarker 模板渲染：${7*7} 探测与 ?new Execute 命令执行](web-generic-ssti-datagear-resolvesql-sql-freemarker-rce.md) | verified | high | 2026-12-11 |
| [DataGear 后台 JDBC 驱动上传替换：篡改 Driver.connect 执行命令，覆盖 error.ftl 回显](web-java-component-datagear-jdbc-driver-upload-connect-rce.md) | verified | high | 2026-11-07 |
| [diyhi BBS 后台话题编辑器 fileFormat 白名单可追加 jsp：配置写入 systemsetting 表而界面回显 properties 默认值，前台附件上传 JSP 解析 getshell](web-java-component-diyhi-bbs-fileformat-setting-jsp-getshell.md) | verified | high | 2026-12-14 |
| [DolphinScheduler 数据源连接 JDBC URL 双层过滤绕过：URL 编码键名绕过 contains 黑名单 +](web-java-component-dolphinscheduler-datasource-connect-jdbc-url-filter-bypass-file-read.md) | verified | high | 2026-11-11 |
| [DolphinScheduler 资源管理接口任意文件改名+内容覆写：三步换出 /etc/shadow 注入后门账户（UI 目录写 JSP 不解析）](web-java-component-dolphinscheduler-resource-rename-update-content-shadow-backdoor.md) | verified | medium | 2026-12-13 |
| [Druid StatViewServlet 监控台整体未鉴权：直接访问 /druid/websession.html 与 websession.json 读取全站会话 ID](web-java-component-druid-statview-unauth-websession-json.md) | verified | high | 2026-11-08 |
| [Druid StatViewServlet 监控台默认口令登录：数据源、SQL、Session 与 classpath 信息泄露](web-java-component-druid-monitor-default-credentials.md) | verified | medium | 2026-11-05 |
| [Druid 监控台弱口令 → URI 监控导出业务路由 → 自增 ID 接口未授权遍历批量拉取 PII](web-java-component-druid-uri-monitor-route-discovery-sequential-id-pii-dump.md) | verified | medium | 2026-11-08 |
| [Elasticsearch search script_fields 注入 Groovy 动态脚本：Math.class.forName 反射绕过沙盒执行命令并随搜索结果回显](web-java-component-elasticsearch-groovy-script-fields-rce.md) | verified | high | 2026-12-13 |
| [FastCMS 0.1.6 后台插件上传 RCE：PF4J 加载插件并调用 start() 执行任意 Java 代码](web-java-component-fastcms-plugin-upload-pf4j-start-rce.md) | verified | high | 2026-11-05 |
| [FineReport /view/ReportServer 把 query string 当模板渲染，${sql()} 注入 SQLite 写 JSP](web-java-component-finereport-view-reportserver-template-sqli-webshell.md) | verified | high | 2026-11-05 |
| [FineReport 8.0 组合利用：fs_remote_design 目录遍历 + 插件上传 manual_backup 路径移动 + 计划任务命令执行](web-java-component-finereport-8-directory-listing-plugin-move-scheduled-task-rce.md) | verified | high | 2026-11-16 |
| [FineReport DecisionInterceptor 鉴权绕过：reportlets=/ 使模板鉴权返回 null，配合 op=getSessionID 未认证获取合法 sessionID](web-java-component-finereport-getsessionid-auth-bypass.md) | verified | high | 2026-11-05 |
| [FineReport export/excel 的 params XML Formula 注入：Calculator.evalValue 执行 sql()，借 SQLite VACUUM INTO 写 JSP WebShell](web-java-component-finereport-export-excel-formula-sqli-vacuum-webshell.md) | verified | high | 2026-11-05 |
| [FineReport get_geo_json resourcepath 任意文件读取 privilege.xml：XOR 掩码解密 rootManagerPassword 登录数据决策系统](web-java-component-finereport-getgeojson-privilegexml-password-decrypt.md) | verified | high | 2026-11-15 |
| [FineReport ReportServer 无会话参数注入 HSQL 堆叠语句，page_content 渲染时二次触发 RCE](web-java-component-finereport-reportserver-hsql-param-rce.md) | verified | high | 2026-11-05 |
| [FineReport v9 print/ie/pdf 的 sessionID 头进入模板渲染，${sql()} 注入 SQLite 写 JSP WebShell](web-java-component-finereport-print-ie-pdf-sqli-webshell.md) | verified | high | 2026-11-05 |
| [Flink FileUploadHandler multipart filename 路径穿越：任意路由 POST 上传即把文件写到任意绝对路径（CVE-2020-17518）](web-java-component-flink-cve-2020-17518-upload-filename-path-traversal-write.md) | verified | high | 2026-11-18 |
| [Flink JobManagerCustomLogHandler 日志文件名双重 URL 解码路径穿越：v1/jobmanager/logs/:filename 任意文件读取（CVE-2020-17519）](web-java-component-flink-cve-2020-17519-custom-log-double-url-decode-fileread.md) | verified | high | 2026-11-18 |
| [flink-streaming-platform-web JAR 任务提交 RCE：任意 jar 上传/服务端下载 + 主类名，经 flink run 在服务器执行](web-java-component-flink-streaming-platform-web-job-jar-rce.md) | verified | high | 2026-11-10 |
| [GeoServer 2.24.2 WFS GetPropertyValue 表达式注入 RCE：exec() 执行命令与 defineAnonymousClass 内存马](web-java-component-geoserver-wfs-getpropertyvalue-exec-rce.md) | verified | high | 2026-11-07 |
| [GeoServer CVE-2021-40822 TestWfsPost SSRF：url+Host 双参数让服务端请求 AWS IMDS 窃取临时凭证](web-java-component-geoserver-cve-2021-40822-testwfspost-ssrf-imds.md) | verified | high | 2026-11-08 |
| [GeoServer CVE-2023-43795 WPS Reference SSRF：Execute 请求 xlink:href 由服务端 RemoteRequestInputProvider 取回并支持自定义 Header](web-java-component-geoserver-cve-2023-43795-wps-reference-ssrf.md) | verified | high | 2026-11-13 |
| [GeoServer CVE-2023-51444 REST CoverageStore 任意文件写入：file 绝对路径 URL 绕过 Paths 校验 + filename ../../ 穿越](web-java-component-geoserver-cve-2023-51444-coveragestore-absolute-url-traversal.md) | verified | high | 2026-11-08 |
| [GeoServer CVE-2024-36401 OGC Filter PropertyName 表达式注入：WFS GetFeature 的 BBOX/Intersects/Between/NotDisjoint/Math 与 WMS GetMap SLD_BODY 经 GeoTools JXPath 执行任意 Java 方法](web-java-component-geoserver-cve-2024-36401-ogc-filter-propertyname-jxpath-rce.md) | verified | high | 2026-11-08 |
| [GeoServer JDBC 用户组服务 getObject() 反序列化（CVE-2026-129242）：管理员经 REST 上传 HSQLDB 文件库并注册 JDBC 用户组服务，user_props 的 OTHER 列 PROPVALUE 在用户查询时被 ResultSet.getObject 反序列化](web-java-component-geoserver-cve-2026-129242-jdbc-usergroup-getobject-deserialization.md) | draft | high | 2026-12-25 |
| [GlassFish 2 默认口令 admin/adminadmin 登录 4848 管理控制台部署 WAR 获取 WebShell（GlassFish 3/4 远程需先启用 Secure Admin）](web-java-component-glassfish-default-admin-password-console-war-deploy.md) | verified | low | 2026-12-22 |
| [GlassFish Filter 内存马：线程组定位 WebModule 后注入 filterDefs/filterMaps/filterConfigs 动态注册恶意 Filter](web-java-component-glassfish-filter-memshell-webmodule.md) | verified | medium | 2026-11-14 |
| [H2 Console 未授权 JDBC 注入：PostgreSQL loggerFile 写 ASCII JAR + socketFactory 加载 Spring XML RCE](web-java-component-h2-console-postgres-loggerfile-ascii-jar-spring-xml-rce.md) | verified | medium | 2026-11-06 |
| [H2 Console 未授权登录表单：Driver Class 填 javax.naming.InitialContext + rmi/ldap URL 触发 JNDI 注入 RCE](web-java-component-h2-console-unauth-jndi-initialcontext-driver.md) | verified | high | 2026-11-08 |
| [H2 CREATE ALIAS 受限环境 RCE：File.createTempFile + FileUtils 分块写 .so，MethodUtils 反射 System.load](web-java-component-h2-create-alias-file-write-system-load.md) | verified | high | 2026-11-11 |
| [H2 CVE-2022-23221：FORBID_CREATION=TRUE 补丁绕过 + INIT CREATE TRIGGER JavaScript RCE](web-java-component-h2-cve-2022-23221-forbid-creation-bypass-init-rce.md) | verified | high | 2026-11-07 |
| [H2 JDBC URL INIT 单语句 CALL FILE_WRITE 任意文件写：定制加固只盯别名源码不命中内置函数；hex 分块 || 拼接 + 斜杠注释绕路径组件 255 字节限制，-- 注释吞掉尾部连接设置](web-java-component-h2-init-call-file-write-arbitrary-write-hex-chunk.md) | draft | high | 2026-12-25 |
| [H2 JDBC URL 过滤绕过：RUN\SCRIPT 转义、双斜杠文件模式与不可见空格](web-java-component-h2-jdbc-url-filter-bypass-runscript.md) | verified | high | 2026-11-05 |
| [H2 JRE-only RCE：无 javac 时用 CREATE ALIAS FOR 静态方法 + Spring ReflectUtils 加载 XML 执行命令](web-java-component-h2-jre-only-create-alias-static-method-rce.md) | verified | medium | 2026-11-07 |
| [H2 LINK_SCHEMA 的 driver 参数类加载分支：填 javax.naming.InitialContext 让数据库自己打 JNDI，附 H2 2.1.x 全版本仅允许 java: 前缀的版本边界](web-java-component-h2-link-schema-driver-classload-jndi.md) | verified | high | 2026-12-12 |
| [H2 SQL 注入任意文件读写：union select FILE_READ 读文件、FILE_WRITE 写文件——写函数返回字节数导致 union 列类型冲突报错，但文件已落盘](web-java-component-h2-sqli-file-read-file-write.md) | verified | high | 2026-12-12 |
| [H2 堆叠 SQL 注入：CREATE ALIAS 内嵌源码直接执行命令，或定义 LOAD_JAR 别名用 URLClassLoader 加载本地/远程 jar 与 class 投放内存马](web-java-component-h2-sqli-create-alias-load-jar-memshell.md) | verified | medium | 2026-12-10 |
| [H2 的 INIT 只能执行一条语句：出网用 RUNSCRIPT 拉远程 SQL，不出网用 CREATE ALIAS/JS 触发器，INIT 被过滤时改打 TRACE_LEVEL_* 的堆叠执行](web-java-component-h2-init-single-statement-trace-stacked-alias-groovy.md) | verified | medium | 2026-11-09 |
| [h2o-3 <= V3.46.0.8 ImportSQLTable JDBC URL 校验绕过：参数空格/二次 URL 编码 + 恶意 MySQL 服务端 autoDeserialize RCE（CVE-2025-6507/5662/6544）](web-java-component-h2o3-importsqltable-jdbc-url-validation-bypass-rce.md) | verified | high | 2026-11-07 |
| [H3C iMC XVE-2024-4567：Via 请求头命令注入 RCE 与 certutil 分段投递 JSP](web-java-component-h3c-imc-via-header-command-execution.md) | verified | high | 2026-11-05 |
| [Hadoop YARN ResourceManager 未授权：REST API 提交应用执行任意命令](web-java-component-hadoop-yarn-resourcemanager-unauth-submit-app-rce.md) | verified | high | 2026-11-14 |
| [Halo 0.4.3 后台 delBackup 备份删除：type/fileName 直接拼接导致 ../ 路径穿越任意文件删除](web-java-component-halo-delbackup-path-traversal-file-delete.md) | verified | high | 2026-11-05 |
| [Halo 0.4.3 后台主题编辑 getTpl：tplName 未过滤 ../ 路径穿越任意文件读取](web-java-component-halo-theme-gettpl-path-traversal-read.md) | verified | high | 2026-11-05 |
| [Halo 0.4.3 后台主题编辑 saveTpl：tplName 无过滤导致 ../ 路径穿越任意文件写入](web-java-component-halo-theme-savetpl-path-traversal-write.md) | verified | medium | 2026-11-05 |
| [HertzBeat YAML 导入接口 SnakeYAML 反序列化：监控/告警定义导入的 yaml-payload 远程 Jar 加载链（CVE-2024-42323）](web-java-component-hertzbeat-yaml-import-snakeyaml-yaml-payload-rce.md) | verified | high | 2026-12-13 |
| [HSQLDB 1.8 JavaObject/OBJECT 列反序列化：INSERT…SELECT 类型转换触发 Column.convertObject 与 InOutUtil.deserialize](web-java-component-hsqldb-javaobject-object-column-deserialization.md) | verified | medium | 2026-11-09 |
| [HSQLDB CALL 任意静态方法：JDBC 连接内串联 JNDI、c3p0/Spring 二次反序列化与 defineClass RCE](web-java-component-hsqldb-call-static-method-rce.md) | verified | medium | 2026-11-07 |
| [HSQLDB CALL 参数类型落入 OTHER：非标准 Serializable 参数被包装成 JavaObject，getArguments 触发原生反序列化](web-java-component-hsqldb-call-parameter-javaobject-deserialization.md) | verified | medium | 2026-11-17 |
| [HSQLDB file 模式：JDBC URL 指定路径落盘与 .script 无盐 MD5 口令摘要泄露](web-java-component-hsqldb-file-mode-script-hash-leak.md) | verified | high | 2026-11-07 |
| [HSQLDB HTTP 模式连接请求体携带明文账号口令：数据源配置页口令打码/不可见时，把 URL 指向攻击机监听端口即可从连接请求中还原明文密码（兼 SSRF）](web-java-component-hsqldb-http-connect-plaintext-credential-exfil.md) | verified | high | 2026-11-18 |
| [HSQLDB JDBC URL 的 ${} 展开：读取 JVM 系统属性并随连接请求外带（SSRF）](web-java-component-hsqldb-jdbc-url-property-expansion-exfil.md) | verified | high | 2026-11-07 |
| [HSQLDB 文件读写利用：LOAD_FILE/TEXT TABLE 读同目录文件、IMPORT SCRIPT 跨目录报错回读，SCRIPT 命令以 allowFull=true 导出脚本到任意路径写 JSP webshell](web-java-component-hsqldb-load-file-import-script-webshell.md) | verified | high | 2026-11-18 |
| [HtmlUnit CVE-2023-26119：XSLTProcessor 未启用 FEATURE_SECURE_PROCESSING，恶意页面经 Xalan Java 扩展函数在服务端执行命令](web-java-component-htmlunit-cve-2023-26119-xsltprocessor-extension-rce.md) | verified | high | 2026-11-12 |
| [HtmlUnit CVE-2023-49093：CVE-2023-26119 修复不完整，IE 模式 msxml XSLProcessor 仍可用 XSLT 扩展函数在服务端执行命令（<3.8.0）](web-java-component-htmlunit-cve-2023-49093-msxml-xslprocessor-extension-rce.md) | verified | high | 2026-11-12 |
| [HugeGraph AuthenticationFilter 鉴权绕过：getUriInfo().getPath() 未归一化 + endsWith 白名单，任意路径追加 ;versions 即跳过认证（CVE-2024-27349）](web-java-component-hugegraph-authenticationfilter-getpath-semicolon-whitelist-bypass.md) | verified | high | 2026-11-09 |
| [HugeGraph-Hubble 图连接 SSRF 链：/versions 跟随 30x 重定向到 HugeGraph GET /gremlin，无图信息也能执行 Gremlin（CVE-2024-27347）](web-java-component-hugegraph-hubble-graph-connections-redirect-ssrf-gremlin.md) | verified | high | 2026-11-09 |
| [I Doc View /doc/upload 默认 token=testtoken 鉴权绕过 + url 参数任意文件读取：file/UNC/FTP/HTTP(S) 内容落地后回读](web-java-component-idocv-doc-upload-url-arbitrary-file-read.md) | verified | high | 2026-11-12 |
| [I Doc View /html/2word 抓取外部 HTML 链接下载，Windows 反斜杠文件名穿越写入 JSP 前台 RCE](web-java-component-idocv-html-2word-link-download-backslash-path-traversal-jsp-rce.md) | verified | high | 2026-11-13 |
| [JavaMelody /monitoring 未授权：会话列表泄露 JSESSIONID 可劫持在线用户，JNDI/MBeans 泄露密钥文件名与数据库配置](web-java-component-javamelody-monitoring-unauth-session-hijack.md) | verified | medium | 2026-11-07 |
| [JBoss 4.2.3 端口 4446 反序列化：内置 CommonsCollections 3.1 链写文件读 flag](web-java-component-jboss-4-2-3-4446-deserialization.md) | verified | medium | 2026-11-07 |
| [JBoss 6.x jmx-console/JMXInvokerServlet 未授权反序列化：jexboss 一键探测并拿到 Administrator 权限 shell](web-java-component-jboss-jexboss-jmxinvokerservlet-deserialization.md) | verified | high | 2026-11-14 |
| [JBoss AS /invoker/readonly CVE-2017-12149：HttpInvoker 反序列化 RCE](web-java-component-jboss-cve-2017-12149-invoker-readonly-deserialization.md) | verified | medium | 2026-11-07 |
| [JBoss AS 双部署目录差异：admin-console/web-console 404 或 war 部署不生效时，直接把 JSP 上传到 server\web\deploy\jmx-console.war\ 即被解析为 WebShell](web-java-component-jboss-web-deploy-jmx-console-war-jsp-webshell.md) | verified | medium | 2026-12-21 |
| [JBoss BSHDeployer BeanShell 脚本写本地 WAR：服务器出站被防火墙阻断时，createScriptDeployment 落盘 base64 WAR 再 MainDeployer.deploy file:/tmp/shell.war](web-java-component-jboss-bshdeployer-beanshell-local-war-deploy.md) | verified | medium | 2026-12-22 |
| [JBoss EAP/AS 6.x remoting（4446/3873）反序列化 RCE 与 ServerInvocationHandler 注入 RPC 回显](web-java-component-jboss-remoting-serverinvocationhandler-rpc-echo.md) | verified | high | 2026-11-15 |
| [JBoss JMX Console 未授权访问：jboss.deployment addURL 远程 WAR 部署 RCE](web-java-component-jboss-jmx-console-addurl-war-deploy-rce.md) | verified | high | 2026-11-17 |
| [JBoss jmx-console 未授权 DeploymentFileRepository.store：直接写入 JSP 到部署目录 getshell](web-java-component-jboss-jmx-console-deploymentfilerepository-store-jsp-write.md) | verified | high | 2026-11-17 |
| [JBoss JMXInvokerServlet 无远程类加载利用：落地 payload.class + URLClassLoader 加载 + 异常携带命令回显](web-java-component-jboss-jmxinvoker-local-class-urlclassloader-exception-echo.md) | verified | medium | 2026-11-17 |
| [JBoss 未授权 HTTP JMX Invoker 端点：/web-console/Invoker（webconsole_invoker.rb，org.jboss.console.remote.Util）与 /invoker/JMXInvokerServlet（httpinvoker.rb，MarshalledInvocation）调用 MBean 部署 WAR](web-java-component-jboss-web-console-invoker-jmxinvokerservlet-mbean-invoke.md) | verified | medium | 2026-12-22 |
| [JBoss 未授权 RMI/JNDI 调 MBean（twiddle.sh）：get jboss.system:type=ServerInfo 信息收集 + invoke jboss.system:service=MainDeployer deploy 部署远程 WAR 拿 webshell](web-java-component-jboss-twiddle-rmi-jmx-maindeployer-war-deploy.md) | verified | medium | 2026-12-22 |
| [JDBC URL 过滤器只拦显式 autoDeserialize/allowLoadLocalInfile=true 时的绕过：省略参数依赖旧版默认值 + username 参数注入读本地文件](web-java-component-jdbc-mysql-default-local-infile-filter-bypass.md) | verified | medium | 2026-11-15 |
| [JDBC 数据源测试重复 url 参数属性走私：& 开头的第二值拼成 socketFactory，绕过字面量过滤加载 Spring XML RCE](web-java-component-jdbc-duplicate-param-socketfactory-property-smuggling.md) | verified | high | 2026-11-05 |
| [JEECG <=4.0 interfaceTest SSRF 回显 fastjson 1.2.31 反序列化 RCE（/api/../ 绕过鉴权）](web-java-component-jeecg-cve-2023-49442-interface-test-fastjson-rce.md) | verified | high | 2026-11-12 |
| [JEECG 遗留 jeecgFormDemoController commonUpload 附件上传 getshell：改后缀传入 JSP 马子获得服务器文件管理权限](web-java-component-jeecg-formdemo-commonupload-file-upload-webshell.md) | verified | medium | 2026-11-14 |
| [JEECMS ueditor getRemoteImage 远程图片抓取：upfile 多 URL 无校验抓取并按 URL 后缀落盘 .JSP webshell](web-java-component-jeecms-ueditor-getremoteimage-ssrf-jsp-file-write.md) | verified | medium | 2026-11-15 |
| [Jenkins Authorization 误勾 Allow anonymous read access：未认证可读构建历史与凭据插件条目，匿名 Script Console 开放则 Groovy 命令执行](web-java-component-jenkins-anonymous-read-access-authz-misconfig.md) | verified | medium | 2026-12-20 |
| [Jenkins CLI @ 参数任意文件读取（CVE-2024-23897）：args4j 展开文件内容并回显](web-java-component-jenkins-cli-at-file-arbitrary-read-cve-2024-23897.md) | verified | high | 2026-11-06 |
| [Jenkins CVE-2017-1000353 未授权 RCE 利用：/cli 全双工 HTTP 通道同 Session 并发 download/upload，分块上传 remoting preamble 与序列化载荷](web-java-component-jenkins-cve-2017-1000353-cli-full-duplex-deserialization-exploit.md) | verified | high | 2026-12-22 |
| [Jenkins CVE-2018-1000861：Stapler 动态路由白名单绕过 + SecureGroovyScript 编译期沙箱逃逸实现未授权 RCE](web-java-component-jenkins-cve-2018-1000861-stapler-route-acl-groovy-sandbox-bypass.md) | verified | high | 2026-11-21 |
| [Jenkins CVE-2019-1003000：未授权访问 securityRealm/user/admin 路由下的 CpsFlowDefinition/checkScriptCompile，value 里的 Groovy @Grab 让 Grape 拉取恶意 jar，Runners SPI 构造器执行命令](web-java-component-jenkins-cve-2019-1003000-checkscriptcompile-groovy-grab-rce.md) | verified | high | 2026-12-17 |
| [Jenkins Matrix Project Plugin <= 1.13 组合过滤器 Groovy 沙箱绕过（CVE-2019-1003031，配 Script Security <= 1.53 构造器类定义绕过 CVE-2019-1003029）：Job/Configure 在 Combination Filter 提交纯类定义脚本、构造器里执行命令即 RCE](web-java-component-jenkins-matrix-project-combination-filter-groovy-sandbox-bypass.md) | verified | high | 2026-12-15 |
| [Jenkins Remoting 未授权反序列化（CVE-2016-0788）：Remoting API 无身份认证且接受序列化对象，经 JRMP 触发反序列化在 Jenkins 根目录写文件](web-java-component-jenkins-cve-2016-0788-remoting-jrmp-deserialization.md) | verified | low | 2026-12-22 |
| [Jenkins Script Console 用 HudsonPrivateSecurityRealm 创建隐藏账号：UI 用户列表不可见但可正常登录的持久化后门](web-java-component-jenkins-hudson-private-security-realm-hidden-account.md) | verified | medium | 2026-12-14 |
| [Jenkins 仅可重配置已有作业：Build Environment 用 Use secret text(s) or file(s) 把凭据绑定为环境变量，构建步骤 echo 到 userContent 目录形成匿名可读凭据文件](web-java-component-jenkins-job-reconfigure-credential-binding-usercontent-exfil.md) | verified | high | 2026-12-20 |
| [Jenkins 具备建作业权限时新建 Freestyle 项目并添加 Execute Windows batch command 构建步骤，Build Now 后控制台输出回显以 SYSTEM 执行的命令](web-java-component-jenkins-job-create-freestyle-build-step-rce.md) | verified | high | 2026-12-20 |
| [Jenkins 加密凭据值取明文：Script Console 里 hudson.util.Secret.fromString().getPlainText()，或把 GitLab 连接 URL 指向监听端用 Test Connection 钓出 PRIVATE-TOKEN](web-java-component-jenkins-hudson-secret-plaintext-test-connection-token-leak.md) | verified | high | 2026-11-12 |
| [Jenkins 匿名仅有 Job/Configure 权限：改 Execute shell 构建步骤并设 Build periodically，无 Build Now 权限也能定时命令执行](web-java-component-jenkins-anonymous-job-configure-build-periodically-rce.md) | verified | high | 2026-12-21 |
| [Jenkins 控制器 Script Console 经 RemotingDiagnostics 向全部 agent 批量下发 Groovy：一次投放、多节点执行与 base64 嵌套载荷](web-java-component-jenkins-remotingdiagnostics-agent-groovy-spray.md) | verified | medium | 2026-12-14 |
| [Jenkins 有效凭据登录后 Script Console Groovy 命令执行：msf jenkins_script_console 模块自动登录、取 Jenkins-Crumb 并投递反弹 Shell](web-java-component-jenkins-auth-script-console-rce.md) | verified | high | 2026-12-20 |
| [Jenkins 未启用安全认证（未授权 /manage）：Script Console Groovy 直接执行命令并写 webshell](web-java-component-jenkins-unauth-manage-script-console-rce.md) | verified | high | 2026-12-14 |
| [Jenkins 未授权用户名 `..` 路径穿越搬走主 config.xml：重启后进入 Security Disabled，匿名即管理员（CVE-2018-1999001）](web-java-component-jenkins-username-dotdot-legacy-config-move-disable-security-cve-2018-1999001.md) | verified | high | 2026-12-19 |
| [Jenkins 登录入口放行外部公共邮箱账号（第三方 OAuth 登录未限制域）：任意个人邮箱账号登录即获生产 Jenkins 已认证权限，Script Console 一行 Groovy 读服务器文件并可 `.execute()` 执行命令](web-java-component-jenkins-third-party-oauth-open-login-script-console.md) | verified | medium | 2026-12-22 |
| [Jenkins 管理员 Script Console 读取 master.key/hudson.util.Secret 解密 credentials.xml 取凭据横向](web-java-component-jenkins-script-console-master-key-credential-decrypt.md) | verified | high | 2026-11-07 |
| [Jetty 11 内存马：反射注册 HttpConfiguration.Customizer，逐请求执行命令并兼容哥斯拉协议](web-java-component-jetty11-customizer-memshell-godzilla.md) | verified | high | 2026-11-13 |
| [Jetty 11 内存马：遍历 ThreadLocal 取 HttpConnection，请求头执行命令并由响应头回显](web-java-component-jetty11-threadlocal-header-memshell.md) | verified | high | 2026-11-05 |
| [Jetty 11 脚本级内存马：Nashorn Java.extend 实现 HttpConfiguration.Customizer，Unsafe 线程对象图自定位注册](web-java-component-jetty11-nashorn-javaextend-customizer-memshell.md) | verified | high | 2026-11-13 |
| [Jetty 9 Filter 内存马：反射取 ServletHandler._filterPathMappings 注入 FilterMapping](web-java-component-jetty9-servlethandler-filter-memshell.md) | verified | high | 2026-11-08 |
| [Jetty 9 Servlet 内存马：反射调用 ServletHandler.addServlet/addServletMapping 注册 ServletHolder](web-java-component-jetty9-servlethandler-servlet-memshell.md) | verified | high | 2026-11-08 |
| [Jetty 9.4.44+ FilterHolder 内存马初始化绕过：setStarted + setServletHandler + initialize](web-java-component-jetty9-filterholder-initialize-bypass.md) | verified | high | 2026-11-08 |
| [Jetty URIUtil.canonicalPath 双斜杠绕过：//..//..// 让 canonical 长度≥2 绕过 doDotsSlash 拒绝，canonicalPath 返回非 null 而调用方仍用原始 subPath 穿越](web-java-component-jetty-uriutil-canonicalpath-double-slash-bypass.md) | verified | high | 2026-11-09 |
| [Jetty WEB-INF 保护绕过读取 web.xml：CVE-2021-28164 %2e、CVE-2021-28169 ConcatServlet 双重编码、CVE-2021-34429 %u002e 与 %00](web-java-component-jetty-webinf-protection-bypass-cve-2021-28164-28169-34429.md) | verified | high | 2026-11-17 |
| [Jetty webapps 热部署 XML 直接 RCE：<Call class=java.lang.Runtime> 实例化调用链，无需 BCEL/JSP 模块](web-java-component-jetty-webapps-xml-hotdeploy-runtime-exec-rce.md) | verified | high | 2026-11-15 |
| [Jetty XML 配置 + BCEL ClassLoader 内存马：向 webapps 上传 XML 触发静态块，反射注册 Filter 到 ServletHandler](web-java-component-jetty-xml-bcel-filter-memshell.md) | verified | medium | 2026-11-08 |
| [Jetty 解析差异绕 WAF/前置代理：分号路径参数放行、multipart _charset_ 编码、boundary 分号截断、参数名反斜杠清除](web-java-component-jetty-parser-differential-waf-bypass-pathparam-multipart.md) | verified | medium | 2026-11-15 |
| [Jetty 识别与上下文泄露：Server 头/分号路径/404 版本页，未匹配 Host 与 webapps 目录泄露 Context 列表](web-java-component-jetty-fingerprint-context-disclosure.md) | verified | high | 2026-11-15 |
| [jfinal cms FileManager：path/currentpath 未过滤导致任意文件读/写/下载，jsp 直连被 JFinalFilter 404 后靠改写模板拿 RCE](web-java-component-filemanager-arbitrary-read-write-path-traversal-jfinal-filter.md) | verified | high | 2026-11-17 |
| [JimuReport /jmreport/queryFieldBySql 时间盲注：FreeMarker ${} 拼接绕过 sleep 关键词过滤](web-java-component-jimureport-queryfieldbysql-time-blind-sqli.md) | verified | high | 2026-11-05 |
| [JimuReport /jmreport/queryFieldBySql 的 FreeMarker <#include> 任意文件读取](web-java-component-jimureport-queryfieldbysql-freemarker-include-file-read.md) | verified | high | 2026-11-05 |
| [JimuReport /jmreport/save 单元格 AviatorScript 注入 + ReflectUtils.defineClass 注册冰蝎内存马：/jmreport/show 触发求值、/jmreport/showme 以 Referer 鉴权连接](web-java-component-jimureport-save-aviator-defineclass-behinder-memshell.md) | verified | medium | 2026-12-10 |
| [JimuReport /jmreport/save 报表单元格表达式注入：AviatorScript use 或 FreeMarker ?new Execute 执行任意代码](web-java-component-jimureport-save-cell-expression-injection-rce.md) | verified | medium | 2026-11-07 |
| [JimuReport /jmreport/show 未授权布尔盲注：SQL 黑名单漏掉 ascii/having，params 渲染进动态 SQL（CVE-2023-42268 / CVE-2023-41543 同根因）](web-java-component-jimureport-show-unauth-blacklist-boolean-sqli.md) | verified | medium | 2026-12-10 |
| [JimuReport /jmreport/testConnection JDBC URL 注入：H2 init 创建 JavaScript 触发器加载字节码不出网 RCE](web-java-component-jimureport-testconnection-jdbc-h2-javascript-trigger-rce.md) | verified | medium | 2026-11-07 |
| [JimuReport 1.5.6 /jmreport/queryFieldBySql 未授权 FreeMarker ?new Execute RCE：SQL 关键字 WAF 只在渲染后检查](web-java-component-jimureport-queryfieldbysql-execute-ssti-rce.md) | verified | high | 2026-11-08 |
| [JimuReport 1.5.6 /jmreport/qurestSql 未授权注入：apiSelectId 取出 jimu_report_db.db_dyn_sql 模板后 id 参数直拼执行](web-java-component-jimureport-qurestsql-dyndb-sql-injection.md) | verified | high | 2026-11-08 |
| [JimuReport <=1.6.0 queryFieldBySql 的 ObjectConstructor→SpEL 变体：SpelExpressionParser 执行 T(cglib ReflectUtils).defineClass 装载回显内存马，1.6.1 用 SAFER_RESOLVER 修复](web-java-component-jimureport-queryfieldbysql-objectconstructor-spel-defineclass.md) | verified | medium | 2026-11-12 |
| [JimuReport FreeMarker SSTI：jeecg.compute 暴露 Aviator 实现沙箱外 RCE（CVE-2026-51086/51087）](web-java-component-jimureport-freemarker-jeecg-compute-aviator-rce.md) | verified | high | 2026-11-05 |
| [JimuReport queryFieldBySql 的 FreeMarker ObjectConstructor 链：经 ScriptEngineManager 取 Nashorn 执行 JS，再用 defineClass 注入内存马；渲染阶段即执行、SQL 报错不代表失败](web-java-component-jimureport-queryfieldbysql-objectconstructor-nashorn-memshell.md) | verified | high | 2026-11-08 |
| [JimuReport TokenInterceptor 鉴权绕过：previousPage + 数据库中不存在的 jmLink/shareToken/JmReport-Share-Token 即放行](web-java-component-jimureport-token-interceptor-jmlink-auth-bypass.md) | verified | high | 2026-12-10 |
| [JimuReport v2.5.1 硬编码打印插件签名 + Aviator 表达式注入未授权 RCE](web-java-component-jimureport-unauth-aviator-rce.md) | verified | high | 2026-11-05 |
| [Jira <8.4.0 groupuserpicker 未授权用户/组枚举（CVE-2019-8449）：query 命中返回用户与组 JSON](web-java-component-jira-groupuserpicker-cve-2019-8449-unauth-user-group-enumeration.md) | verified | high | 2026-12-14 |
| [Jira CVE-2019-11581 联系管理员表单 Velocity 模板注入：主题字段 $i18n.getClass() 反射 Runtime 执行命令](web-java-component-jira-cve-2019-11581-contactadministrators-ssti-rce.md) | verified | high | 2026-11-15 |
| [Jira CVE-2021-26086 受限文件读取：/s/x/_/;/x/WEB-INF/... 用分号路径参数骗过 UrlRewriteFilter 负向断言，经 RequestDispatcher 转发读取 WEB-INF 文件](web-java-component-jira-cve-2021-26086-semicolon-urlrewrite-webinf-file-read.md) | verified | high | 2026-11-16 |
| [Jira CVE-2021-39115 管理员改写 .vm 邮件/页脚模板：Velocity 沙箱下用 $jirautils 加载 SpEL 执行命令](web-java-component-jira-cve-2021-39115-admin-vm-template-spel-rce.md) | verified | high | 2026-11-15 |
| [Jira REST /rest/api/2/user/picker 未授权用户名枚举：命中返回用户对象、未命中 total 0](web-java-component-jira-user-picker-unauth-username-enumeration.md) | verified | high | 2026-11-15 |
| [Jira Seraph CVE-2022-0540：在 .jspa 动作 URL 追加分号路径参数，令角色查找失配而 WebWork 仍分发动作](web-java-component-jira-cve-2022-0540-seraph-semicolon-auth-bypass.md) | verified | high | 2026-11-15 |
| [Jira 数据库后渗透：dbconfig.xml 取库凭据、cwd_user PKCS5S2 哈希替换登录、cwd_membership 改 jira-administrators 提权](web-java-component-jira-db-cwd-membership-admin-credential-hijack.md) | verified | high | 2026-11-15 |
| [Jira 管理员安装 MyGroovy 插件执行 Groovy 脚本反弹 shell：UPM 上传插件 + Console Runtime.exec](web-java-component-jira-mygroovy-admin-plugin-groovy-rce.md) | verified | high | 2026-11-15 |
| [Jolokia 1.5.0 代理 target.url 的 JNDI 注入补丁绕过：默认黑名单只拦 service:jmx:rmi:///jndi/ldap: 前缀，改用 rmi:// 协议经 JRMP Reference 远程类加载仍 RCE（CVE-2018-1000130）](web-java-component-jolokia-proxy-jndi-ldap-blacklist-rmi-bypass.md) | verified | high | 2026-12-21 |
| [Jolokia mimeType 参数把响应 Content-Type 从 application/json 改成 text/html：路径段中的 <svg onload> 原样回显成可执行 HTML → 反射型 XSS（CVE-2018-1000129）](web-java-component-jolokia-mimetype-content-type-override-reflected-xss.md) | verified | high | 2026-12-21 |
| [Jolokia 代理模式未授权 JNDI 注入 RCE（CVE-2018-1000130）：代理请求 JSON 的 target.url 填 service:jmx:rmi:///jndi/ldap://… 让服务端发起 LDAP 连接并远程加载类](web-java-component-jolokia-proxy-target-url-jndi-injection-rce.md) | verified | high | 2026-12-21 |
| [jshERP 3.3 前台 RCE：getUserAllList 未授权泄露 admin 哈希，password 替换登录后上传恶意插件 jar 并 installByPath 安装](web-java-component-jsherp3-getuseralllist-plugin-upload-rce.md) | verified | high | 2026-11-12 |
| [Kafka Connect /connectors 未授权创建 Debezium 连接器：database.history.producer.sasl.jaas.config 的 JndiLoginModule JNDI 注入（CVE-2023-25194）](web-java-component-kafka-connect-debezium-sasl-jaas-jndi.md) | verified | high | 2026-11-13 |
| [Karaf/OSGi HttpService 注册内存 Servlet WebShell：BundleActivator 跟踪 HttpService 后 registerServlet](web-java-component-karaf-osgi-httpservice-servlet-memshell.md) | verified | high | 2026-11-07 |
| [Kingbase8 JDBC ConfigurePath 本地属性文件注入：socketFactory 通配符加载临时文件 Spring XML RCE](web-java-component-kingbase8-jdbc-configurepath-tempfile-spring-xml-rce.md) | verified | high | 2026-11-06 |
| [kkFileView 4.2.0–4.4.0-beta 压缩包预览 Zip Slip：zip 条目 ../ 拼接到 hack.zip_ 缓存目录后未校验，任意文件写入](web-java-component-kkfileview-compress-zipslip-arbitrary-write.md) | verified | high | 2026-11-10 |
| [kkFileView getCorsFile 任意文件读取：读 .bash_history 定位解析缓存目录并下载归档](web-java-component-kkfileview-getcorsfile-bashhistory-cache-artifact.md) | verified | high | 2026-11-06 |
| [kkFileView v4.0.0 getCorsFile 的 urlPath 未限制协议与目标：file:// 任意文件读取与云元数据 SSRF](web-java-component-kkfileview-getcorsfile-urlpath-ssrf-file-read.md) | verified | high | 2026-11-05 |
| [Lerx CMS 6.3.0 后台模板下载 SSRF + ZIP 解压落 Web 目录 GetShell：downloadRemote 无来源校验下载任意 URL，解压到 templates/portal 后冰蝎连接 shell.jsp](web-java-component-lerx-templet-download-ssrf-zip-unzip-jsp-shell.md) | verified | high | 2026-11-21 |
| [Liferay Portal CVE-2020-7961：JSONWS 参数名以 :类名 后缀注入 parameterType，JSONFactoryUtil.looseDeserialize 按攻击者指定类反序列化，C3P0 userOverrides 二次反序列化远程类加载 RCE](web-java-component-liferay-cve-2020-7961-jsonws-param-type-injection-c3p0-rce.md) | verified | high | 2026-12-14 |
| [Litemall 对象存储删除接口 key 未规范化导致任意文件删除](web-java-component-litemall-storage-delete-arbitrary-file.md) | verified | high | 2026-11-05 |
| [logback 配置可覆盖且启用 scan：扫描周期重载恶意配置，insertFromJNDI JNDI RCE、SaxEventRecorder XXE、jmxConfigurator 无认证 JMX](web-java-component-logback-config-overwrite-scan-jndi-xxe-jmx.md) | verified | high | 2026-12-14 |
| [Lucee 未授权访问 admin.search.index.cfm：恶意文件名作为 JSON 键写入 searchindex.cfm 触发 CFML 代码执行（imgProcess.cfm 任意写 / .lex 上传 zip:// 两种入口）](web-java-component-lucee-admin-search-index-filename-cfml-injection-rce.md) | verified | high | 2026-11-18 |
| [ManageEngine ADAudit Plus CVE-2022-28219：/api/agent XXE 经 jar: 缓存投递序列化载荷，Cewolf readObject 触发 RCE](web-java-component-manageengine-cve-2022-28219-adaudit-xxe-jar-cache-cewolf-rce.md) | verified | high | 2026-11-15 |
| [ManageEngine ADSelfService Plus CVE-2021-40539：/./ 前缀绕过 RestAPI 鉴权 + smartcard 任意文件上传 + keytool KEY_LENGTH 命令注入加载 class RCE](web-java-component-manageengine-cve-2021-40539-restapi-dotpath-upload-keytool-rce.md) | verified | high | 2026-11-15 |
| [ManageEngine CVE-2022-47966：SAMLResponse 的 XML Signature/Encryption Transform 在验签前执行 XSLT，旧 xmlsec 未开 secure-processing 致 Xalan 扩展函数 RCE](web-java-component-manageengine-cve-2022-47966-saml-xmlsec-xslt-transform-rce.md) | verified | medium | 2026-11-14 |
| [ManageEngine Desktop Central CVE-2020-10189：mdmLogUploader 的 udid 参数目录穿越上传 ysoserial 载荷，CewolfRenderer 按 img 路径读取触发 FileStorage.readObject RCE](web-java-component-manageengine-cve-2020-10189-mdmloguploader-udid-traversal-cewolf-deserialization-rce.md) | verified | high | 2026-12-14 |
| [ManageEngine Desktop Central CVE-2021-44515：;.ma URI 截断跳过 SecurityFilter，mdmLogUploader 穿越上传 zip 顶替 MEServer 类加载 RCE](web-java-component-manageengine-cve-2021-44515-mdm-log-uploader-filter-bypass-zip-rce.md) | verified | high | 2026-11-16 |
| [ManageEngine Password Manager Pro CVE-2022-35405：PmpApiServlet XML-RPC serializable 类型反序列化（SerializableParser.getResult readObject）预认证 SYSTEM RCE](web-java-component-manageengine-cve-2022-35405-xmlrpc-serializable-deserialization-rce.md) | verified | high | 2026-11-15 |
| [ManageEngine ServiceDesk Plus CVE-2021-44077 前台 RCE：ImportTechnicians 未授权上传覆盖 bin 下 msiexec.exe，/./RestAPI/s247action 触发执行](web-java-component-manageengine-cve-2021-44077-servicedesk-importtechnicians-upload-s247action-rce.md) | verified | high | 2026-11-16 |
| [MCMS 5.2.4 FileAction 未授权上传：黑名单仅 .exe/.jsp，jspx 与 Windows NTFS ADS ::$DATA 绕过写 WebShell](web-java-component-mcms-fileaction-upload-blacklist-jspx-ads.md) | verified | high | 2026-11-07 |
| [MCMS 5.2.4 双路由前缀鉴权绕过：/ms/** 需登录、无前缀 /cms/** 直接未授权访问](web-java-component-mcms-dual-route-prefix-auth-bypass.md) | verified | high | 2026-11-07 |
| [MCMS 5.2.4 模板 ZIP 解压 Zip Slip：entry 名 ../../test.html 绕过 tempDir 过滤写入 webapp 根目录](web-java-component-mcms-template-unzip-zipslip.md) | verified | high | 2026-11-07 |
| [MCMS 上传路径校验只拦 ../：uploadPath 传绝对路径/根路径绕过 checkUploadPath，模板、Logo 与 file/upload 三处任意目录写文件](web-java-component-mcms-checkuploadpath-absolute-path-upload.md) | verified | high | 2026-11-10 |
| [Metabase CVE-2021-41277：GeoJSON url 参数任意文件读取](web-java-component-metabase-cve-2021-41277-geojson-file-read.md) | verified | high | 2026-11-05 |
| [Metabase CVE-2023-38646：未授权 setup-token 泄露 + /api/setup/validate JDBC 校验注入 H2 init JavaScript 触发器 RCE](web-java-component-metabase-cve-2023-38646-setup-token-h2-init-javascript-rce.md) | verified | high | 2026-11-13 |
| [MySQL Connector/J < 8.0.27 SQLXML.getSource(DOMSource) XXE：驱动内 DocumentBuilderFactory 未禁外部实体](web-java-component-mysql-connector-j-sqlxml-getsource-dom-xxe.md) | verified | medium | 2026-11-16 |
| [Nacos /v1/cs/ops/derby 未授权 SQL 查询（CVE-2021-29442）：select 开头即执行，导出用户表与 BCrypt 口令](web-java-component-nacos-derby-ops-unauth-sqli-user-dump.md) | verified | high | 2026-11-08 |
| [Nacos AuthFilter 末尾斜杠绕过：ControllerMethodsCache 取不到 method 时直接放行请求](web-java-component-nacos-authfilter-trailing-slash-uri-lookup-bypass.md) | verified | high | 2026-11-08 |
| [Nacos Derby 有 token 场景 RCE：removal 导入 SQL 装 jar + CREATE FUNCTION 回显命令，JMG 静态方法触发内存马，分块 BLOB 不出网写 jar](web-java-component-nacos-derby-authed-removal-jar-memshell.md) | verified | high | 2026-12-10 |
| [Nacos Derby 未授权到 RCE：/v1/cs/ops/data/removal 导入 SQL，sqlj.install_jar / EXPORT_QUERY_LOBS_TO_EXTFILE / create type external 加载恶意类](web-java-component-nacos-derby-removal-sqlj-install-jar-rce.md) | verified | high | 2026-11-08 |
| [Nacos serverIdentity 请求头鉴权绕过：配置 server.identity.key/value 后带对应头即跳过 JWT 校验](web-java-component-nacos-server-identity-header-auth-bypass.md) | verified | high | 2026-11-08 |
| [Nacos 默认 token.secret.key：用公开默认密钥 HS256 伪造 accessToken 绕过鉴权](web-java-component-nacos-default-token-secret-key-jwt-forge.md) | verified | high | 2026-11-08 |
| [Nacos 默认配置 nacos.core.auth.enabled=false：未授权访问 v1/auth/users 枚举/新建用户并登录控制台](web-java-component-nacos-default-auth-disabled-user-admin.md) | verified | high | 2026-11-08 |
| [Netflix Conductor CVE-2020-9296：/api/metadata/taskdefs 任务定义表达式求值加载 $$BCEL$$ 类 RCE](web-java-component-conductor-cve-2020-9296-taskdefs-bcel-rce.md) | verified | high | 2026-11-22 |
| [Netflix Titus CVE-2020-9297：JobDescriptor 的 soft/hard 约束键经 SchedulingConstraintSetValidator 拼入 buildConstraintViolationWithTemplate，EL 表达式求值 RCE](web-java-component-netflix-titus-cve-2020-9297-constraint-key-el-injection.md) | verified | high | 2026-11-22 |
| [Netty ChannelPipeline 内存马：替换 doOnChannelInit 注入恶意 Handler](web-java-component-netty-pipeline-memshell.md) | verified | high | 2026-11-05 |
| [Nexus CVE-2020-10204 与 Hibernate Validator CVE-2020-10693：$\A{...} 绕过 stripJavaEl 后被旧解析器还原为 EL](web-java-component-nexus-cve-2020-10204-hibernate-validator-escaped-el-bypass.md) | verified | high | 2026-11-16 |
| [Nexus Repository Manager 3 go/group memberNames EL 注入 RCE（CVE-2020-10199）：BCEL ClassLoader 加载任意类并用 404 头回显](web-java-component-nexus-cve-2020-10199-el-injection-bcel-rce.md) | verified | high | 2026-11-15 |
| [Nexus Repository Manager 3 未授权 previewAssets JEXL 表达式注入：extdirect filter 传 expression/type=jexl 直接 RCE（CVE-2019-7238，3.x-3.14.0）](web-java-component-nexus-extdirect-previewassets-jexl-injection-rce.md) | verified | high | 2026-11-21 |
| [Nexus Repository Manager CVE-2018-16621：RolesExistValidator 把 roles 拼进违规消息模板导致 EL 注入 RCE](web-java-component-nexus-cve-2018-16621-roles-bean-validation-el-injection.md) | verified | high | 2026-11-16 |
| [O2OA invoke 脚本类黑名单 scriptingBlockedClasses 绕过：Runtime 被禁后用 Class.forName 反射取回，Class 再被禁后改用 ClassLoader.loadClass 继续命令执行](web-java-component-o2oa-invoke-scripting-blocked-classes-reflection-classloader-bypass.md) | verified | high | 2026-12-11 |
| [O2OA NodeAgent 20010 未授权 + 固定 credential：syncFile 路径穿越任意文件写（SSH 公钥）与 ctl -rst 重载恶意 war RCE](web-java-component-o2oa-nodeagent-20010-unauth-syncfile-war-rce.md) | verified | high | 2026-12-11 |
| [O2OA 默认口令登录后「添加接口」驻入 Java.type 代码，通过 JNDI 外带实现 RCE](web-java-component-o2oa-default-credential-invoke-jndi-rce.md) | verified | high | 2026-11-08 |
| [OA 后台监控 cacheDump.jsp：b/m/p 参数拼入 Groovy 脚本经 ScriptEvaluator.eval 执行命令（需登录）](web-java-component-oa-monitor-cachedump-groovy-injection-rce.md) | verified | medium | 2026-11-15 |
| [oasys OA image/** 接口把 requestURI 去掉 /image 后直接拼 rootpath 读文件：删除 /image 后残留的 .. 与斜杠重组出 ../ 穿越任意文件读取](web-java-component-oasys-userpanel-image-requesturi-replace-traversal-read.md) | verified | high | 2026-11-14 |
| [ONLYOFFICE Document Server 存储 key 路径穿越导致任意文件写](web-java-component-onlyoffice-storage-key-path-traversal-file-write.md) | verified | medium | 2026-11-05 |
| [ONLYOFFICE Document Server 未授权 WebSocket：任意 docid 换取签名下载 URL 读取文档，默认签名密钥可直接构造下载链接并冒充聊天身份](web-java-component-onlyoffice-websocket-unauth-document-download.md) | verified | high | 2026-11-14 |
| [ONLYOFFICE runtime.json 热加载与配置合并导致安全开关静默降级](web-java-component-onlyoffice-runtime-config-hot-reload-downgrade.md) | verified | medium | 2026-11-05 |
| [ONLYOFFICE x2t 转换器 DOCX Zip Slip 任意文件写：写 FileConverter/bin 下恶意 .so 与后门启动脚本，转换时加载执行获得未授权 RCE](web-java-component-onlyoffice-x2t-docx-zipslip-so-hijack-rce.md) | verified | high | 2026-11-14 |
| [ONLYOFFICE 文档宏 eval 型 XSS：通过未授权 WebSocket 把宏注入文档，受害者打开即执行，同源 Nextcloud 下静默创建管理员](web-java-component-onlyoffice-macro-eval-xss-nextcloud-admin.md) | verified | high | 2026-11-14 |
| [ONLYOFFICE 文档转换器 SSRF：auth/转换命令指定任意 URL，服务器拉取并转换为文档（可探测内网与云元数据）](web-java-component-onlyoffice-converter-ssrf-metadata.md) | verified | medium | 2026-11-14 |
| [Openfire CVE-2023-32315：AuthCheckFilter 只查 `..`/`%2e`，用 Jetty `%u002e` 非标准 Unicode 解码穿越绕过管理控制台鉴权](web-java-component-openfire-cve-2023-32315-authcheckfilter-u002e-traversal.md) | verified | high | 2026-11-13 |
| [OpenTSDB /q 的 wxh 参数注入 Gnuplot 命令行：反引号执行任意命令](web-java-component-opentsdb-q-wxh-gnuplot-command-injection.md) | verified | medium | 2026-11-18 |
| [PgJDBC CVE-2022-21724：可控 JDBC URL 的 socketFactory/socketFactoryArg 实例化 ClassPathXmlApplicationContext 加载 Spring XML RCE](web-java-component-pgjdbc-cve-2022-21724-socketfactory-spring-xml-rce.md) | verified | high | 2026-11-15 |
| [pgjdbc RefreshRow 列名注入（CVE-2022-31197）：恶意表列名拼进 refreshRow 重建的 SELECT 造成堆叠 SQL 执行](web-java-component-pgjdbc-cve-2022-31197-refreshrow-column-sqli.md) | verified | high | 2026-11-15 |
| [PgJDBC socketFactory 接 Swing JLabel HTML 对象标签：反射实例化 JLabel 加载 Batik JSVGCanvas 远程 SVG/Jar RCE（ManageEngine 实战）](web-java-component-pgjdbc-socketfactory-jlabel-batik-jsvgcanvas-rce.md) | verified | high | 2026-11-14 |
| [PIGX `/api/admin/dsconf` 的 dsName 拼接 JDBC URL 参数注入：`?`/`&` 注入 connectTimeout 与 socketFactory，借 ClassPathXmlApplicationContext 加载远程 Spring XML 执行命令](web-java-component-pigx-dsconf-dsname-jdbc-url-injection-socketfactory-rce.md) | verified | high | 2026-12-25 |
| [PostgreSQL JDBC 的 loggerLevel/loggerFile 当任意文件写用：把 JSP 代码塞进 URL，靠 = 截断让驱动把 shell 写进 Web 目录](web-java-component-pgjdbc-loggerfile-jsp-webshell-file-write.md) | verified | medium | 2026-11-09 |
| [PublicCMS savePlaceMetaData 任意文件上传（CVE-2024-40550）：path 仅删除 ".."，可向 include 目录写入任意 HTML 造成同源存储型 XSS](web-java-component-publiccms-saveplacemetadata-upload-stored-xss.md) | verified | high | 2026-11-08 |
| [PublicCMS 模板替换路径穿越改写预置脚本，配合 execScript 执行导致 RCE](web-java-component-publiccms-template-replace-traversal-execscript-rce.md) | verified | medium | 2026-11-07 |
| [PublicCMS 站点模板上传 originalFilename 目录穿越：-site.zip 后缀约束下的任意路径文件写入](web-java-component-publiccms-sitefile-upload-traversal-write.md) | verified | medium | 2026-11-12 |
| [Rebuild /filex/del-make-share 未授权 SQL 注入：20 位 ID 参数拼接 DELETE 语句删除全表数据](web-java-component-rebuild-unauth-sqli-del-share-id-delete.md) | verified | medium | 2026-11-12 |
| [Rebuild 内置默认账号 admin/admin 与 rebuild/rebuild 可直接登录管理后台](web-java-component-rebuild-default-user-login.md) | verified | high | 2026-11-12 |
| [Rebuild 未授权受限文件读取 ~/.rebuild/.rebuild 安装配置：默认 AES 密钥 REBUILD2018 解密数据库口令](web-java-component-rebuild-unauth-file-read-install-config-aes-default-key.md) | verified | high | 2026-11-12 |
| [Resin 3.x/4.x 无回显利用的三种取 request/response 路径：ThreadLocals 扫描、ServletInvocation.getContextRequest 与 TcpSocketLink.getCurrentRequest](web-java-component-resin-request-response-echo-threadlocals-servletinvocation-tcpsocketlink.md) | verified | high | 2026-11-12 |
| [Resin 4.x Filter 内存马（内部结构直写）：反射 caucho.application 取 WebApp，向 _filterMap/_filters/_instances 注入 FilterMapping、FilterConfigImpl 与 Filter 实例](web-java-component-resin-filter-memshell-internal-maps.md) | verified | medium | 2026-11-14 |
| [Resin 4.x Filter 内存马：反射 WebApp.addFilterMapping 动态注册恶意 Filter，配合 ClassLoader.defineClass 注入冰蝎 Filter](web-java-component-resin-filter-memshell-webapp-addfiltermapping.md) | verified | high | 2026-11-12 |
| [Resin 4.x Servlet 内存马：反射 WebApp.addServletMapping 动态注册恶意 Servlet](web-java-component-resin-servlet-memshell-webapp-addservletmapping.md) | verified | high | 2026-11-15 |
| [Resin 管理后台（resin-admin）部署 WAR：默认仅本机访问（resin_admin_external=false）、密码 MD5+Base64/SSHA 不可逆、Resin 4 需先启用 HTTPS 8443 才能 Web Deploy](web-java-component-resin-admin-console-ssl-deploy-war-webshell.md) | verified | medium | 2026-12-22 |
| [Resin 解析漏洞：*.jsp 正则匹配含 path-info 的 URI 与 %uXXXX 解码绕过 URL 过滤](web-java-component-resin-jsp-pathinfo-uri-unescape-parser-bypass.md) | verified | high | 2026-11-14 |
| [RocketMQ NameServer updateConfig 任意文件写入（CVE-2023-37582）：黑名单只拦 configStorePathName 而实际反射字段是 configStorePath](web-java-component-rocketmq-namesrv-updateconfig-configstorepath-file-write-cve-2023-37582.md) | verified | high | 2026-11-13 |
| [RocketMQ updateBrokerConfig 的 rocketmqHome 命令注入 RCE（CVE-2023-33246）](web-java-component-rocketmq-updatebrokerconfig-command-injection-cve-2023-33246.md) | verified | high | 2026-11-11 |
| [SkyWalking <8.4.0 GraphQL queryLogs metricName 拼接 H2 SQL 注入：file_write 写恶意 class + LINK_SCHEMA 经 Class.forName 加载执行 static 块 RCE](web-java-component-skywalking-graphql-metricname-sqli-h2-file-write-link-schema-rce.md) | verified | high | 2026-11-18 |
| [Smartbi RMIServlet 反射调用 DataSourceService：DB2 JDBC clientRerouteServerListJNDIName 触发 JNDI RCE](web-java-component-smartbi-rmiservlet-db2-jdbc-jndi-rce.md) | verified | medium | 2026-11-05 |
| [Smartbi RMIServlet 服务端 JS/Rhino 表达式执行：checkExpression 与 checkJavaScript 命令执行](web-java-component-smartbi-rmiservlet-js-rhino-expression-rce.md) | verified | medium | 2026-11-05 |
| [Smartbi V10 *.stub + jsonpCallback：GET 转 POST 绕过仅拦 POST 的 DB2 RCE 补丁](web-java-component-smartbi-rmiservlet-stub-jsonpcallback-get-post-bypass.md) | verified | medium | 2026-11-05 |
| [Smartbi V10 windowUnloading 参数分裂：鉴权检查与 RMIServlet 实际调用方法不一致的绕过](web-java-component-smartbi-v10-windowunloading-auth-parse-split-bypass.md) | verified | medium | 2026-11-05 |
| [Solr CVE-2017-12629 RunExecutableListener 事件触发面：event 选 newSearcher/firstSearcher 在 /config 后 core.reload 立即触发 RCE（无需 /update），postCommit 需 /update，postOptimize 需 update 带 optimize 参数](web-java-component-solr-cve-2017-12629-runexecutablelistener-event-trigger-variants.md) | verified | high | 2026-12-22 |
| [Solr CVE-2023-50386：BACKUP/RESTORE 导出恶意配置集 class 到 collection 的 lib 目录，创建 Collection 时经 URLClassLoader 加载执行](web-java-component-solr-cve-2023-50386-backup-restore-configset-class-deploy-rce.md) | verified | high | 2026-11-11 |
| [Solr HTTP 参数注入：应用未对拼进 Solr 查询 URL 的用户输入再编码，用 %26 注入 shards/qt/shards.qt/stream.body 等参数 → 越过 /select 打 Config/Update、跨集合读写与数据修改](web-java-component-solr-http-parameter-injection-shards-qt-config-update.md) | verified | medium | 2026-12-15 |
| [Solr Velocity RCE 实战：Windows 下 Runtime.exec 需 cmd /c 执行内建命令，JSP 写入 Solr 上下文绕过业务 *.jsp 登录过滤器](web-java-component-solr-velocity-rce-windows-cmd-c-jsp-webshell-auth-filter-gap.md) | verified | high | 2026-11-15 |
| [Solr 响应注入 XSS：fl 里用 ValueAugmenterFactory（name:[value v='…']）塞入任意内容，再搭 [xml] 转换器把未转义内容原样回显到结果文档](web-java-component-solr-response-xss-fl-value-xml-transformer.md) | verified | medium | 2026-12-15 |
| [Solr 本地参数注入：q 已被 URL 编码仍能传 {!type=…} 本地参数——xmlparser 解析器 XXE（CVE-2017-12629）与 join 解析器跨集合读取](web-java-component-solr-local-params-injection-xmlparser-join-parser.md) | verified | medium | 2026-12-15 |
| [spider-flow CVE-2024-0195：/function/save 的 name/parameter/script 拼接后 Nashorn eval，注入 }Java.type(...) 执行命令，存量函数重启再执行](web-java-component-spider-flow-cve-2024-0195-function-nashorn.md) | verified | high | 2026-11-12 |
| [Spring Cloud Data Flow Skipper 包上传 name 未过滤 ../：包目录与 zip 写路径双重穿越，解压实现任意文件写入](web-java-component-scdf-skipper-upload-name-traversal-arbitrary-file-write.md) | verified | high | 2026-12-13 |
| [spring-integration-zip 1.0.0 UnZipTransformer 目录穿越（CVE-2018-1261）：匿名 ZipEntryCallback 未校验条目名，解压写 workDirectory 之外](web-java-component-spring-integration-zip-cve-2018-1261-unziptransformer-zipslip.md) | verified | high | 2026-11-14 |
| [Swing HTML object classid 的 ObjectView 反射原语：任意 Component 无参构造 + 单 String setter（JSVGCanvas.setURI 链）](web-java-component-swing-html-object-classid-objectview-gadget.md) | verified | high | 2026-11-15 |
| [SysAid On-Premise CVE-2023-47246 /userentry 任意文件上传：accountId 路径穿越 + zlib(zip) 落盘后解压写 JSP](web-java-component-sysaid-cve-2023-47246-userentry-zip-slip-upload.md) | verified | high | 2026-11-13 |
| [TeamCity CVE-2023-42793：/**/RPC2 路径免鉴权，createToken 命名 RPC2 窃取管理员 token 并 RCE](web-java-component-teamcity-cve-2023-42793-rpc2-pathset-bypass-token-rce.md) | verified | high | 2026-11-11 |
| [TeamCity CVE-2024-27198：jsp 参数改写视图名 + 分号路径参数剥离，二次 dispatch 绕过鉴权创建 token](web-java-component-teamcity-cve-2024-27198-jsp-view-dispatch-semicolon-auth-bypass.md) | verified | high | 2026-11-11 |
| [UEditor Java 上传文件名 JSON 注入：BaseState 字符串拼接污染下游 JSON 解析与 fastjson](web-java-component-ueditor-filename-json-injection-parse-sink.md) | verified | high | 2026-11-09 |
| [vCenter CVE-2021-21972 根因、版本区间与跨平台落地：uploadova 解压 TAR 条目 ../ 穿越任意文件写，evilarc 构造包写 Windows statsreport JSP 获 SYSTEM / Linux vsphere-ui authorized_keys 登录](web-java-component-vcenter-cve-2021-21972-evilarc-windows-jsp-linux-ssh.md) | verified | high | 2026-11-18 |
| [VMware vCenter CVE-2021-22005：analytics telemetry 接口 _c/_i 拼接日志文件名路径穿越，未授权写任意 .json 文件](web-java-component-vcenter-cve-2021-22005-telemetry-log-pathtraversal-file-write.md) | verified | high | 2026-11-16 |
| [VMware vCenter CVE-2021-22005：CEIP analytics 代理路径穿越 + Velocity 写 JSP 到 vSphere ROOT，/idm/..;/ 访问 root Webshell](web-java-component-vcenter-cve-2021-22005-ceip-analytics-agent-jsp-file-write.md) | verified | high | 2026-11-08 |
| [VMware vRealize Network Insight CVE-2023-20887 预认证 RCE：/saas. 绕过 nginx 本机 ACL，Thrift createSupportBundle 的 nodeId 命令注入](web-java-component-vrni-cve-2023-20887-thrift-nodeid-rce.md) | verified | high | 2026-11-13 |
| [VMware vRealize Operations CVE-2021-21975：/nodes/thumbprints POST 地址直拼 GET 的全回显 SSRF](web-java-component-vrealize-cve-2021-21975-nodes-thumbprints-ssrf.md) | verified | high | 2026-11-17 |
| [VMware vRealize Operations CVE-2021-21983：证书上传 name 拼路径任意文件写入 JSP WebShell](web-java-component-vrealize-cve-2021-21983-certificate-upload-arbitrary-file-write-rce.md) | verified | high | 2026-11-17 |
| [WebSphere 6.1 管理控制台默认 admin 登录后部署 WAR 应用获取 JSP webshell：ADMA0157E 与 web-app 2.3 兼容性绕过](web-java-component-websphere-61-admin-default-war-deploy-webshell.md) | verified | medium | 2026-11-17 |
| [WebSphere IIOP 反序列化（CVE-2020-4450）：WSIFPort_EJB readObject 触发 JNDI，恶意 WSDL 把 findByPrimaryKey 映射到 ELProcessor.eval RCE](web-java-component-websphere-cve-2020-4450-iiop-wsif-jndi-el-rce.md) | verified | high | 2026-11-21 |
| [WebSphere ND 11006 反序列化 RCE（CVE-2019-4279）：TcpNodeMessage 铺垫 Neighbor + BcastMsgRunTask 调 UploadFileToAllNodes（含 RpcInvokeMessage 单包变体）](web-java-component-websphere-nd-11006-tcpnode-bcastmsgruntask-deser-rce.md) | verified | high | 2026-12-14 |
| [WildFly(Undertow) Filter 内存马：DeploymentInfo.addFilter + insertFilterUrlMapping + Deployment.getFilters().addFilter 动态注册 ManagedFilter](web-java-component-wildfly-undertow-filter-memshell-deploymentinfo-managedfilters.md) | verified | high | 2026-11-14 |
| [WildFly(Undertow) Servlet 内存马：向 ManagedServlets.managedServletMap 塞入 ServletHandler 并重建 setupServletChains 生成的 exactPathMatches](web-java-component-wildfly-undertow-servlet-memshell-managedservletmap-exactpathmatches.md) | verified | high | 2026-12-13 |
| [WSO2 API Manager 数据源测试 SOAP 接口：H2 validationQuery 用 CSVWRITE+FILE_READ 写 webapp 读 flag](web-java-component-wso2-ndatasourceadmin-h2-validationquery-file-read.md) | verified | high | 2026-11-06 |
| [XXL-JOB 2.4.1 CVE-2024-24113：后台 jobinfo/trigger 的 addressList 未校验造成 SSRF 窃取 accessToken，再伪造 /run 触发执行器 RCE](web-java-component-xxl-job-admin-addresslist-ssrf-token-theft-rce.md) | verified | high | 2026-12-10 |
| [XXL-JOB admin 默认口令 admin/123456 登录：GLUE 计划任务跨平台命令执行与 executor 出网排查](web-java-component-xxl-job-admin-default-password-glue-task-rce.md) | verified | high | 2026-11-11 |
| [XXL-JOB CVE-2024-42681 子任务越权：childJobId 只校验存在性不校验任务组权限，低权用户借父任务触发他人执行器上的子任务](web-java-component-xxl-job-cve-2024-42681-childjob-authorization-bypass.md) | verified | high | 2026-12-10 |
| [XXL-JOB executor /run 2.2.0+ 伪造：REST JSON 与默认 accessToken default_token 利用，兼 <2.1.2 Hessian 协议](web-java-component-xxl-job-executor-run-default-token-rce.md) | verified | high | 2026-11-11 |
| [XXL-Job Executor 1.9.2 瘦身版 Jetty 内存马：从线程栈反射取 JettyServer 的 HandlerCollection，向 _handlers 前置恶意 Handler](web-java-component-xxl-job-executor-jetty-handler-collection-memshell.md) | verified | high | 2026-11-09 |
| [XXL-Job Executor 2.3.0（Tomcat 9）GLUE 任务注入 Filter 内存马：遍历线程组取 TomcatEmbeddedContext 后动态注册 filter](web-java-component-xxl-job-executor-tomcat-filter-memshell-threadgroup.md) | verified | high | 2026-11-12 |
| [XXL-JOB executor 9999 未授权命令执行：直接 POST /run 覆盖 GLUE 脚本，gluesource 落盘成为取证点](web-java-component-xxl-job-executor-unauth-run-glue-rce.md) | verified | high | 2026-11-09 |
| [XXL-JOB 数据库写入 xxl_job_info 恶意 CRON 任务：trigger_status 置 1 触发 executor 执行 GLUE 命令](web-java-component-xxl-job-db-insert-cron-job-rce.md) | verified | high | 2026-11-11 |
| [YAMCS 算法脚本 java-expression 注入：Runtime.exec 执行并用输出参数回显](web-java-component-yamcs-algorithm-java-expression-rce.md) | verified | medium | 2026-11-07 |
| [Zimbra CVE-2019-9670 Autodiscover XXE 读 localconfig → 低权 Token → SSRF 换管理员 Token → clientUploader 上传 JSP getshell](web-java-component-zimbra-cve-2019-9670-autodiscover-xxe-ssrf-admin-upload.md) | verified | high | 2026-11-22 |
| [Zimbra CVE-2025-25064 ZimbraSync CancelPendingAccountOnlyRemoteWipe 设备 ID 拼接 SQL 注入（UNION 回显）](web-java-component-zimbra-cve-2025-25064-remotewipe-device-id-sqli.md) | verified | medium | 2026-12-11 |
| [Zimbra RestFilter 参数名直转 request 属性：注入 javax.servlet.include.servlet_path 触发 /h/rest 本地文件包含（CVE-2025-68645）](web-java-component-zimbra-restfilter-param-attribute-lfi.md) | verified | high | 2026-11-05 |
| [ZooKeeper AdminServer IP 认证绕过：伪造 X-Forwarded-For 冒充 127.0.0.1](web-java-component-zookeeper-admin-ip-auth-bypass.md) | verified | high | 2026-11-05 |
| [zt-zip 1.12 ZipUtil.unpack 目录穿越：IdentityNameMapper 原样返回条目名，解压可写任意路径（1.13 修复）](web-java-component-zt-zip-unpack-identitynamemapper-zipslip.md) | verified | high | 2026-11-14 |
| [东方通 TongWeb 控制台 twusers.properties 初始口令未改导致后台登录](web-java-component-tongweb-default-console-credentials.md) | verified | medium | 2026-11-05 |
| [云安宝-云匣子 /3.0/authService/config 登录前拦截器 fastjson 1.2.38 AutoType → C3P0 userOverridesAsString Hex 反序列化（CC6+ScriptEngineManager 回显）RCE](web-java-component-yunxiabox-authservice-config-fastjson-c3p0-hex-rce.md) | verified | high | 2026-11-11 |
| [亿赛通 CDG dlpPolicy/importPolicy.do 反序列化 RCE：上传文件经 DES(esafenet) 解密后 byteToObject，CC1 链执行命令](web-java-component-esafenet-cdg-importpolicy-deserialization-rce.md) | verified | high | 2026-11-11 |
| [亿赛通 CDG LinkFilterService 权限绕过：path/userId/cur 经 CDGUtil 加密直传，构造 systemadmin 会话进入后台](web-java-component-esafenet-cdg-linkfilterservice-auth-bypass.md) | verified | high | 2026-11-11 |
| [低代码平台数据源配置校验接口 JDBC URL 注入：H2 init CREATE TRIGGER JavaScript 不出网 RCE](web-java-component-lowcode-datasource-validate-h2-javascript-trigger-rce.md) | verified | medium | 2026-11-06 |
| [原始 Netty ServerBootstrapAcceptor.childHandler 替换：全局 Handler 内存马与 cmd 头回显](web-java-component-netty-serverbootstrapacceptor-childhandler-memshell.md) | verified | high | 2026-11-07 |
| [可控 JDBC URL 连恶意 MySQL 服务端 + SQLXML.getSource(DOMSource)：驱动解析查询结果 XML 触发盲 XXE 外带](web-java-component-mysql-jdbc-url-sqlxml-getsource-blind-xxe.md) | verified | high | 2026-12-13 |
| [大华智慧园区 attachment_clearTempFile.action：bean.recId 字符串拼接 SQL 注入](web-java-component-dahua-attachment-cleartempfile-recid-sqli.md) | verified | medium | 2026-11-07 |
| [大华智慧园区 AttachmentAction downloadByUrlAtt：filePath 直入 URL.openStream 任意文件读取](web-java-component-dahua-attachment-downloadbyurlatt-fileread.md) | verified | high | 2026-11-07 |
| [大华智慧园区 deleteFtp 接口 Fastjson 1.2.44 反序列化 RCE（JdbcRowSetImpl JNDI）](web-java-component-dahua-swingcardrecord-deleteftp-fastjson.md) | verified | medium | 2026-11-07 |
| [大华智慧园区 emap devicePoint_addImgIco 任意文件上传：后缀取自上传文件名并写入 webapps/upload/emap/society_new](web-java-component-dahua-emap-devicepoint-addingico-upload.md) | verified | high | 2026-11-09 |
| [大华智慧园区 emap MyInterceptor 鉴权绕过：permission 默认 true 且 catch 吞异常，hasSubsystem=true 触发 NPE 即放行](web-java-component-dahua-emap-myinterceptor-catch-auth-bypass.md) | verified | high | 2026-11-09 |
| [大华智慧园区 getFaceCapture 分页 orderBy 报错注入：CXF WebService 将排序字段直接拼入 order by](web-java-component-dahua-getfacecapture-orderby-sqli.md) | verified | high | 2026-11-09 |
| [大华智慧园区 MaterialController 任意文件上传：原始文件名与内容直写 Web 目录](web-java-component-dahua-material-file-upload-webshell.md) | verified | medium | 2026-11-07 |
| [大华智慧园区 MyBatis ORDER BY 排序参数 SQL 注入（Material/Player bycondition 接口）](web-java-component-dahua-wpms-mybatis-orderby-sqli.md) | verified | medium | 2026-11-07 |
| [大华智慧园区 publishing UserAuthenticationFilter 路径包含即放行：/publishing/publishing/* 与 css/js/png/gif 后缀全模块未授权](web-java-component-dahua-publishing-userauthenticationfilter-path-whitelist-bypass.md) | verified | high | 2026-11-09 |
| [大华智慧园区 user_getUserInfoByUserName 未授权泄露 loginPass：按 md5(loginName:dss:password) 规则爆破管理员口令](web-java-component-dahua-usergetuserinfobyusername-unauth-hash-leak.md) | verified | high | 2026-11-09 |
| [契约锁 OFD 上传 Zip Slip 覆盖热补丁 JAR：热加载 static 块执行 RCE](web-java-component-qiyuesuo-ofd-zipslip-hotpatch-jar-rce.md) | verified | medium | 2026-11-07 |
| [契约锁安全补丁 security.rsc 硬编码 RSA 私钥：离线解密还原 PdfverifierPreventWrapper 过滤配置](web-java-component-qiyuesuo-security-rsc-hardcoded-rsa-key-decrypt.md) | verified | medium | 2026-11-07 |
| [帆软 FineReport largedataset/export/excel 的 functionParams 注入 Formula：evalValue 执行 SQL() 函数](web-java-component-finereport-largedataset-export-excel-formula-sqli.md) | verified | medium | 2026-11-05 |
| [帆软 FineReport V9 svginit 任意文件覆盖：ChartSaveSvgAction 把 filePath 中 chartmapsvg 之后的内容拼到 WEB-INF/assets 并允许 ../，用 __CONTENT__ 覆盖 update.jsp 或写 shell.svg.jsp](web-java-component-finereport-svginit-chartsavesvg-filepath-traversal-webshell.md) | verified | high | 2026-11-17 |
| [帆软 FineReport 内置测试用户统一默认口令 123456 登录管理后台（CNVD-2024-37222）](web-java-component-finereport-builtin-user-default-password.md) | verified | high | 2026-11-05 |
| [恶意 HSQLDB 服务端反打客户端：OTHER 类型列存序列化 payload，HSQLDB Manager/Java 客户端查询触发 ResultSet.getObject→JavaObjectData.getObject 反序列化](web-java-component-hsqldb-rogue-server-object-column-client-deser.md) | verified | high | 2026-11-18 |
| [某商业 HRMS 应用集成网关 XXE（CVE-2013-3821/CVE-2017-3548）经 localhost SSRF 绕过 IP 限制打内嵌 Axis 1.4 AdminService，部署 Pluto Deploy 类 copy/addToEntityReg 篡改 XML 落 JSP 得 SYSTEM RCE](web-java-component-hrms-xxe-axis14-adminservice-pluto-deploy-copy-jsp-rce.md) | verified | high | 2026-12-22 |
| [某国产商用 JavaEE 应用服务器 /console/service 未授权 HttpInvoker commonCall 反射调用 InvokedCommonBean.checkJndi 触发 JNDI 注入，补丁只拦 ldap 漏 ldaps](web-java-component-appserver-httpinvoker-commoncall-checkjndi-ldaps-jndi.md) | verified | medium | 2026-12-25 |
| [某国产商用 JavaEE 应用服务器 /console/service 未授权 HttpInvoker 远程方法调用：routeToCall 调 MBean 改 accesslog pattern/suffix/目录并启用，请求日志落盘为 JSP webshell](web-java-component-appserver-httpinvoker-mbean-accesslog-jsp-webshell.md) | verified | medium | 2026-12-25 |
| [某国产商用 JavaEE 应用服务器 /ejbserver/ejb 动态注册 EJB 端点：OEJP 协议头后 ServerMetaData 与 EJBRequest.readExternal 两次原生反序列化，xbean BeanFactory+ELProcessor 链绕过默认黑名单 RCE](web-java-component-appserver-ejb-oejp-deserialization-xbean-elprocessor-rce.md) | verified | high | 2026-12-25 |
| [某国产商用 JavaEE 应用服务器未授权 HttpInvoker 调 Deployer MBean（HostConfig.deployDirectories）：把 autodeploy 下写入 JSP 的目录部署成 8088 新 Context 拿 webshell](web-java-component-appserver-httpinvoker-deployer-mbean-autodeploy-directory.md) | verified | medium | 2026-12-25 |
| [某国产商用 JavaEE 应用服务器未授权信息泄露：/console/notinrealm/rest/commons/location 返回安装路径，HttpInvoker commonCall getServerInfo 返回版本号](web-java-component-appserver-notinrealm-location-serverinfo-disclosure.md) | verified | high | 2026-12-25 |
| [某国产商用报表平台大屏插件未授权复用包导入链：tplPath=reportlets 归一化空串放行鉴权 → props.name 注入 H2 JDBC URL INIT=CALL FILE_WRITE 任意写 → 写 ROOT webapp JSP（绕只监控 webroot 的 JSP-Monitor）→ 请求触发 RCE](web-java-component-reportserver-reuse-pack-tplpath-empty-h2-init-filewrite-jsp-rce.md) | draft | high | 2026-12-25 |
| [某报表平台复用包附件层任意 WEB-INF 写入：SafeImportIO 白名单放行 .xml/.env，投毒 WEB-INF/web.xml（jsp-file→x.env + load-on-startup）→ Tomcat 检测 web.xml 变化重载 → jspInit 执行 RCE（无触发请求）](web-java-component-reportserver-reuse-attachment-webxml-jspinit-reload-rce.md) | draft | medium | 2026-12-25 |
| [某报表平台模板 XML class 属性实例化链：GeneralXMLTools.readXMLable 按 class 属性 newInstance → H2 FILE_WRITE 把类字节复制进 WEB-INF/classes（CONCAT 拼 classes 绕过目录检查）→ WebappClassLoader 按需加载 → 静态块执行 RCE](web-java-component-reportserver-template-class-attr-newinstance-h2-class-copy-rce.md) | draft | medium | 2026-12-25 |
| [泛微 e-cology /mobile/DBconfigReader.jsp 未授权输出硬编码 DES 密钥加密的数据库配置：解密得 JDBC 账号口令](web-java-component-weaver-ecology-dbconfigreader-des-config-leak.md) | verified | high | 2026-12-14 |
| [泛微 e-cology 10 DataConnController JDBC URL 注入：任意驱动加载 + H2 init JavaScript 触发器 RCE（含 MySQL 文件读取/DB2 JNDI）](web-java-component-weaver-ecology10-dataconn-jdbc-h2-init-rce.md) | verified | medium | 2026-11-07 |
| [泛微 e-cology 9.0 Resin InvokerServlet 暴露 BshServlet：/weaver/bsh.servlet.BshServlet 未授权 BeanShell 命令执行（CNVD-2019-32204）](web-java-component-weaver-ecology-bshservlet-invoker-rce.md) | verified | high | 2026-12-14 |
| [泛微 e-cology 后台 JavaCodeToObject 动态编译 RCE：getInterfaceRegisterCustomOperation 的 javaCode 经 newInstance 静态块执行](web-java-component-weaver-ecology-javacode-dynamicengine-backend-rce.md) | verified | high | 2026-11-15 |
| [泛微 e-cology 后台 JDBC socketFactory 加载上传 XML 注入内存马：materialLib 上传 + datasource 测试链](web-java-component-weaver-ecology-jdbc-socketfactory-memshell.md) | draft | high | 2026-11-05 |
| [泛微 e-cology 集群模式前台任意文件上传：X-Forwarded-For 绕过 IP 校验 + tokenCheck.jsp 泄漏 license 伪造 token + 补丁包 ZIP 解压 JSP 落盘](web-java-component-weaver-ecology-clusterupgrade-upload-jsp-webshell.md) | verified | high | 2026-11-13 |
| [泛微 E10 addMysqlMonitor 未授权 JDBC URL：allowLoadLocalInfile=true + 恶意 MySQL 服务端读取服务器文件](web-java-component-weaver-e10-addmysqlmonitor-jdbc-local-infile-read.md) | verified | high | 2026-11-07 |
| [海康威视综合安防 /center/api/installation/detection 未授权命令注入：machines.id 经 assembleCheckInstallEnvs/convertExecuteCommand 进入 analysisCmdexeExecuteResult](web-java-component-hikvision-isecure-installation-detection-rce.md) | verified | medium | 2026-11-08 |
| [海康威视综合安防 iSecure Center 任意文件上传：文件名路径穿越写 JSP GetShell](web-java-component-hikvision-isecure-file-upload-path-traversal-rce.md) | verified | high | 2026-11-05 |
| [海康综合安防 iSecure Center 未授权配置泄露 + 两处任意文件读取：config.properties/env 与 files;.css、orgManage ../ 入口收割组件凭据](web-java-component-hikvision-isecure-config-leak-file-read-credential-harvest.md) | verified | high | 2026-12-13 |
| [用友 GRP-U8 /Proxy r9packet AS_DataRequest 未授权注入：DataSetProviderData 的 Data 直拼 MSSQL，select db_name() 回显并 xp_cmdshell 执行命令](web-java-component-yonyou-grp-u8-proxy-as-datarequest-xp-cmdshell-rce.md) | verified | high | 2026-11-16 |
| [用友 NC /lfw/core/rpc 未授权 JSON-RPC 反射调用：ServiceLocator 服务定位把 rpcname 带入 JNDI（ldap://）注入](web-java-component-yonyou-nc-lfw-rpc-reflection-service-locator-jndi.md) | verified | high | 2026-11-11 |
| [用友 NC 6.5 CourseWareAction.download fileName 路径穿越任意文件读取（web.xml 回显）](web-java-component-yonyou-nc65-courseware-download-fileread.md) | verified | high | 2026-11-06 |
| [用友 NC Cloud /ncchr/pm/fb/attachment/uploadChunk 任意文件上传：fileGuid 与原始文件名未过滤，路径穿越写 JSP](web-java-component-yonyou-nccloud-attachment-uploadchunk-fileguid-traversal.md) | verified | medium | 2026-11-12 |
| [用友 NC Cloud /ncchr/pm/staff/queryStaffByName SQL 注入：name 拼接 like 查询，Oracle 时间盲注实测打通](web-java-component-yonyou-nccloud-staff-querystaffbyname-sqli.md) | verified | high | 2026-11-12 |
| [用友 NC Cloud ncchr LoginFilter 鉴权绕过：JWT 密钥硬编码 defaultSecret，自签 accessTokenNcc 头即放行](web-java-component-yonyou-nccloud-ncchr-loginfilter-jwt-defaultsecret-bypass.md) | verified | high | 2026-11-12 |
| [用友 NC ComboOperTools importCombo JAXB XXE：setExpandEntityReferences(false) 仍解析外部实体并 OOB 读文件](web-java-component-yonyou-nc-comboopertools-importcombo-jaxb-xxe.md) | verified | high | 2026-11-07 |
| [用友 NC PortalSpecServiceImpl.createSkinFile 任意文件上传：接口名作 rpcname 反射调用 + 双 URL 编码绕过 '/' 截断写 webroot](web-java-component-yonyou-nc-portalspec-createskinfile-upload.md) | verified | high | 2026-11-11 |
| [用友 NC6.5 MtAppTimeLineAction doApply SQL 注入：meapk 拼接绕过 sqlEncode 的 chrw 包装](web-java-component-yonyou-nc65-mtapptimeline-doapply-sqli.md) | verified | high | 2026-11-06 |
| [用友 NC65 mp 模块 UploadFileServlet 任意文件上传：LoginInterceptor 用 getRequestURL 对 IGNORE_URI 做子串匹配，/mp/login/../ 绕过鉴权 getshell](web-java-component-yonyou-nc65-mp-uploadfileservlet-logininterceptor-url-bypass.md) | verified | high | 2026-11-12 |
| [用友 NCCloud GatewayServlet 反射调用 ProcessFileUtils 命令拼接 RCE](web-java-component-yonyou-nccloud-gateway-reflection-command-injection.md) | verified | medium | 2026-11-05 |
| [用友 U8 Cloud NCCloudGatewayServlet 反射调用 IFileTrans 任意文件上传写 WebShell](web-java-component-yonyou-u8-nccloudgateway-ifiletrans-file-upload.md) | verified | high | 2026-11-05 |
| [用友 U8 Cloud ServiceDispatcherServlet InvocationInfo.readExternal 嵌套反序列化：白名单外壳内嵌 CC6/TemplatesImpl 绕过 token 直接 RCE](web-java-component-yonyou-u8-servicedispatcher-invocationinfo-readexternal-cc6.md) | verified | medium | 2026-11-07 |
| [用友 U8 Cloud ServiceDispatcherServlet 补丁绕过：硬编码 tenantId 伪造 token + 长度前缀 InvocationInfo 反序列化写 WebShell](web-java-component-yonyou-u8cloud-servicedispatcher-patch-bypass-token-upload.md) | verified | medium | 2026-11-05 |
| [用友 U8 Cloud ServiceDispatcherServlet：InvocationInfo 反序列化 + 硬编码 tokenSeed 伪造 token 反射调用文件写入方法 getshell](web-java-component-yonyou-u8-servicedispatcher-invocationinfo-token-file-write.md) | verified | high | 2026-11-05 |
| [用友 U8-OA 基础版 operaFileActionController.jsp：path/context 任意文件覆盖写 JSP getshell](web-java-component-yonyou-u8oa-operafileactioncontroller-arbitrary-file-overwrite.md) | verified | high | 2026-11-08 |
| [用友 U8C 暴露 BeanShell Servlet：/servlet/~ic/bsh.servlet.BshServlet 未鉴权执行脚本，certutil 拉取 JSP WebShell](web-java-component-yonyou-u8c-bsh-servlet-beanshell-exec.md) | verified | medium | 2026-11-08 |
| [用友 U8Cloud NCCloudGatewayServlet 20250924 补丁分析：ts+HMAC 校验仍以硬编码 nctoken 为密钥，旧 RCE 链被黑名单封堵](web-java-component-yonyou-u8cloud-nccloudgateway-20250924-patch-hmac-auth-bypass.md) | verified | medium | 2026-11-07 |
| [用友 U8Cloud 多接口 SQL 注入：KeyWord*ReportQuery、AppPhoneServletService、ReportDetailDataQuery、ArchiveVerify 参数拼接（MSSQL 时间盲注验证）](web-java-component-yonyou-u8cloud-multi-service-sqli.md) | verified | high | 2026-11-12 |
| [用友时空 KSOA ImageUpload servlet 任意文件上传：filepath/filename 参数把 JSP 写进 Web 根](web-java-component-yonyou-ksoa-imageupload-arbitrary-file-upload.md) | verified | medium | 2026-11-08 |
| [用友时空 KSOA 未授权 JSP SQL 注入：PreviewKPQT/PrintZP*/PrintZPYG/fillKP 等十余处参数直接拼接（MSSQL）](web-java-component-yonyou-ksoa-unauth-jsp-sqli-multi-endpoint.md) | verified | high | 2026-11-08 |
| [网动 ActiveUC gsCheckUser 未鉴权 XXE：AuthorizedInfo 直入 dom4j DocumentHelper.parseText](web-java-component-activeuc-gscheckuser-dom4j-xxe.md) | verified | medium | 2026-11-06 |
| [网动 ActiveUC meetingShow!downloadDocument 未鉴权 filePath 路径穿越任意文件读取](web-java-component-activeuc-meetingshow-downloaddocument-arbitrary-file-read.md) | verified | high | 2026-11-06 |
| [网动 ActiveUC user!exportUsers 登录后 iBATIS $ 拼接 SQL 注入（temps → PK_TEMP IN）](web-java-component-activeuc-exportusers-ibatis-dollar-sqli.md) | verified | medium | 2026-11-06 |
| [网动 ActiveUC versionCtr!editVersion 未鉴权 ZIP 上传：解压目录穿越 + jsp/jspx 后缀过滤与 ::$DATA 绕过](web-java-component-activeuc-versionctr-upload-unzip-zipslip.md) | verified | medium | 2026-11-06 |
| [致远 M3 前台日志注入二阶 Fastjson RCE：推送接口把 userMessageId 写进 app.log，日志读取接口反序列化触发 C3P0/TemplatesImpl](web-java-component-seeyon-m3-pns-log-injection-fastjson-rce.md) | verified | high | 2026-11-13 |
| [致远 OA A8 thirdpartyController.do 任意用户登录：enc 为 Base64+字符偏移，伪造 L/M/T 参数指定默认管理员 memberId](web-java-component-seeyon-thirdpartycontroller-enc-arbitrary-user-login.md) | verified | high | 2026-11-11 |
| [致远 OA ajax.do 反射调用 formulaManager：formulaExpression 拼进 Groovy 脚本执行，黑名单可绕过写 JSP WebShell](web-java-component-seeyon-ajaxdo-formulamanager-groovy-file-write-jsp.md) | verified | high | 2026-11-11 |
| [致远 OA ajax.do 未授权访问：needlessUrlMap 子串匹配叠加 Spring UrlPathHelper 路径规范化，借 /main.do/../ajax.do 或 /autoinstall.do/../ajax.do 绕过 CTPSecurityFilter](web-java-component-seeyon-ajaxdo-needless-urlmap-path-normalization-auth-bypass.md) | verified | high | 2026-11-13 |
| [致远 OA autoinstall.do 前台未授权，login_locale Cookie 目录穿越下载任意 ZIP](web-java-component-seeyon-autoinstall-login-locale-zip-traversal.md) | verified | high | 2026-11-05 |
| [致远 OA CTPSecurityFilter 鉴权链：ServletAuthenticator 白名单只覆盖部分 servlet，其余落入无校验 defaultAuthenticator](web-java-component-seeyon-ctpsecurityfilter-servlet-auth-gap.md) | verified | medium | 2026-11-12 |
| [致远 OA fileToExcelManager.saveExcelInBase 任意文件写入：filePath 不校验，CSV 双引号包裹用换行闭合写 JSP WebShell](web-java-component-seeyon-filetoexcelmanager-saveexcelinbase-arbitrary-file-write-jsp.md) | verified | high | 2026-11-13 |
| [致远 OA REST 重置密码权限绕过：密码段追加 .do 让 /seeyon/rest/... 走 SpringController 会话校验，普通用户重置管理员密码](web-java-component-seeyon-rest-changepassword-dotdo-auth-bypass.md) | verified | high | 2026-11-11 |
| [致远 OA wpsAssistServlet 未授权任意文件上传：flag=save 进入 oaSaveFile，realFileType 拼接路径穿越落 jsp](web-java-component-seeyon-wpsassistservlet-realfiletype-upload-traversal.md) | verified | medium | 2026-11-12 |
| [致远 OA xrdController.do checkIsSign 文件名目录穿越：覆盖已有 JSP 致 RCE](web-java-component-seeyon-xrdcontroller-checkissign-file-copy-traversal.md) | verified | medium | 2026-11-05 |
| [致远OA /seeyon/htmlofficeservlet DBSTEP V3.0 协议上传：首行长度头 + 键值行后直接尾随 JSP 代码，落盘 WebShell](web-java-component-seeyon-htmlofficeservlet-dbstep-upload-jsp-webshell.md) | verified | medium | 2026-12-15 |
| [致远OA A8 officeservlet 任意文件读取：iMsgServer2000 64 字节包头 + 变种 Base64，LOADTEMPLATE 触发 MsgFileLoad](web-java-component-seeyon-officeservlet-imsgserver2000-file-read.md) | verified | high | 2026-11-11 |
| [致远OA OFD 解压 Zip Slip：saveFile 控制 fileId 上传恶意包、content.do invokingForm 触发解压写 Web 根 JSPX 致 RCE](web-java-component-seeyon-ofd-unzip-zipslip-webshell-write.md) | verified | high | 2026-11-11 |
| [蓝凌 EKP custom.jsp varkind 未授权任意文件读取：读 admin.properties + 默认密钥解密管理员口令，登录后台后 admin.do datasource 参数 SSRF/JNDI 命令执行](web-java-component-landray-ekp-varkind-custom-file-read-admin-password-ssrf-jndi-rce.md) | verified | high | 2026-11-17 |
| [蓝凌 EKP dataxml.jsp 的 s_bean=sysFormulaSimulateByJS：script 参数经 BeanShell 解释器执行命令](web-java-component-landray-ekp-dataxml-sbean-beanshell-rce.md) | verified | high | 2026-11-08 |
| [蓝凌 EKP dataxml.jsp 鉴权绕过：design.xml 请求级 query 规则 validator=true 凭 service=sysTagTagsService 覆盖模块默认 roleValidator，匿名触发公式脚本求值](web-java-component-landray-ekp-dataxml-auth-bypass-query-validator-override.md) | verified | medium | 2026-12-13 |
| [蓝凌 EKP RedirectServlet `/ui-ext/**` 匿名路径未授权文件读取：`/./ui-ext/./` 绕过前缀判断，拼接 file: URL 读 resource 目录与请求日志](web-java-component-landray-ekp-redirectservlet-uiext-unauth-file-read.md) | verified | high | 2026-11-13 |
| [蓝凌 EKP V16 /fssc/common/ 模块 defaultValidator=true 默认放行：未列入 design.xml 校验路径的 fsscCommonPortlet.do 匿名可达，fdNum 拼接 Hibernate createQuery 形成布尔盲注](web-java-component-landray-ekp-fssc-common-portlet-hql-sqli-unauth.md) | verified | high | 2026-12-13 |
| [蓝凌 EKP V16 SysUiComponent#replaceExtend 未鉴权目录复制：把受保护 JSP 目录搬到匿名路径实现前台 RCE](web-java-component-landray-ekp-sysuicomponent-replaceextend-directory-copy.md) | verified | medium | 2026-11-08 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
