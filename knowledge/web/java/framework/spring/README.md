# Spring

## 这层是什么

Spring Framework/Spring Boot 漏洞与利用。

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
| [Actuator env 未授权：从 propertySources 里捞 AK/SK 与数据源口令，一路接管 OSS 与 MySQL](web-java-framework-spring-actuator-env-ak-sk-oss-db-takeover.md) | verified | low | 2026-11-09 |
| [CVE-2010-1622：Spring MVC 数据绑定覆盖 classLoader.URLs 加载远程 JAR，自定义 JSTL 标签文件执行命令](web-java-framework-spring-cve-2010-1622-classloader-urls-remote-jar-jstl-tag-rce.md) | verified | high | 2026-11-15 |
| [CVE-2024-38816：RouterFunctions+FileSystemResource 静态资源目录遍历，%5c 反斜杠让 cleanPath 消掉 ../ 但文件解析仍穿越](cve-2024-38816-spring-routerfunctions-filesystemresource-encoded-backslash-traversal.md) | verified | high | 2026-12-13 |
| [CVE-2024-38821：WebFlux 静态资源受保护时用双斜杠/点段路径绕过 Spring Security 授权](cve-2024-38821-spring-security-webflux-static-resource-double-slash-bypass.md) | verified | high | 2026-12-10 |
| [CVE-2025-22223：泛型父类/接口上的方法安全注解不生效，@Secured/@PreAuthorize 保护被绕过](cve-2025-22223-spring-security-method-security-generic-superclass-bypass.md) | verified | high | 2026-12-10 |
| [CVE-2026-22733 Spring Boot CloudFoundry Actuator：web.ignoring 整段路径 + HandlerMapping 无 catch-all 导致认证绕过](web-java-framework-spring-cloudfoundry-actuator-ignoring-bypass.md) | verified | high | 2026-11-05 |
| [Enjoy 模板引擎 SSTI：springMacroRequestContext 取 Spring Bean/ClassLoader，经 Jackson+SpEL 加载内存马](web-java-framework-spring-enjoy-template-springmacrocontext-spel-memshell.md) | verified | high | 2026-11-06 |
| [Java URL.getHost 与 RestTemplate(UriComponentsBuilder) 解析差异：白名单看到 127.0.0.1、请求却发往攻击者域名并带出内部 X-Auth 头（CVE-2024-22243 SSRF）](web-java-framework-spring-uri-vs-resttemplate-host-parse-ssrf-cve-2024-22243.md) | verified | high | 2026-12-10 |
| [Litemall 评论接口大量赋值：普通用户伪造管理员回复内容（CVE-2025-6702）](web-java-framework-spring-requestbody-mass-assignment-admin-content-forgery.md) | verified | medium | 2026-11-05 |
| [RuoYi 定时任务 SnakeYAML 注入 Spring 拦截器内存马：非 web 线程用 SpringUtils.applicationContext 取上下文，TCCL(LaunchedURLClassLoader) defineClass 解决 fat jar 类隔离](web-java-framework-spring-ruoyi-job-snakeyaml-interceptor-memshell.md) | verified | high | 2026-11-16 |
| [Spring @RequestBody 大量赋值：普通用户注入 role 字段注册为管理员](web-java-framework-spring-requestbody-mass-assignment-privilege-escalation.md) | verified | high | 2026-11-05 |
| [Spring AntPathMatcher 大小写不敏感 + Unicode ſ：路由命中 service、拦截器却漏判](web-java-framework-spring-antpathmatcher-unicode-long-s-case-bypass.md) | verified | high | 2026-11-06 |
| [Spring Boot 1.x useSuffixPatternMatch + CAS AuthenticationFilter 注册 /admin/*：/admin. 后缀变体跳过 CAS 过滤器仍路由到 /admin](web-java-framework-spring-boot-1-5-suffix-pattern-match-cas-filter-auth-bypass.md) | verified | high | 2026-11-17 |
| [Spring Boot Actuator /trace 未授权读取请求跟踪：提取响应 Set-Cookie/Authorization 中的会话 Cookie 与 JWT 重放登录后台](web-java-framework-spring-actuator-trace-cookie-jwt-replay.md) | verified | medium | 2026-11-17 |
| [Spring Boot Actuator env + refresh 注入 bootstrap.location：远程 YAML 触发 SnakeYAML ScriptEngineManager RCE](web-java-framework-spring-actuator-bootstrap-location-yaml-rce.md) | verified | high | 2026-11-07 |
| [Spring Boot Actuator env + refresh：eureka.client.serviceUrl.defaultZone 中的 ${属性} 占位符被解析后，经 Eureka 出站请求的 Basic 认证头外带环境属性（PID 示例）](web-java-framework-spring-actuator-env-eureka-placeholder-property-exfil.md) | verified | high | 2026-12-09 |
| [Spring Boot Actuator env 写 spring.datasource.tomcat.validationQuery：Tomcat JDBC 池连接校验查询被替换为任意 SQL，对当前数据库执行增删改](web-java-framework-spring-actuator-env-tomcat-validationquery-arbitrary-sql.md) | verified | medium | 2026-12-17 |
| [Spring Boot Actuator env 改 spring.datasource.tomcat.url 并用 max-active 拉高连接上限：旧连接不生效时靠负载迫使 Tomcat 池新建连接走篡改后的 JDBC URL](web-java-framework-spring-actuator-env-tomcat-url-max-active-new-connection-jdbc.md) | verified | medium | 2026-12-17 |
| [Spring Boot Actuator env 改写 HikariCP connection-test-query：H2 CREATE ALIAS 编译 Java 执行命令](web-java-framework-spring-actuator-env-hikari-connection-test-query-h2-alias-rce.md) | verified | medium | 2026-11-17 |
| [Spring Boot Actuator env 改写 spring.datasource.url：refresh 后触发 MySQL JDBC autoDeserialize 反序列化 RCE](web-java-framework-spring-actuator-env-datasource-url-mysql-jdbc-deserialization.md) | verified | medium | 2026-11-08 |
| [Spring Boot Actuator env 未授权泄露环境变量与配置源，定位内部备份文件下载路径](web-java-framework-spring-actuator-env-config-backup-path.md) | verified | high | 2026-11-06 |
| [Spring Boot Actuator env 篡改 eureka.client.serviceUrl.defaultZone：Eureka 客户端从恶意注册中心 XStream 反序列化 RCE](web-java-framework-spring-actuator-eureka-client-xstream-deserialization-rce.md) | verified | high | 2026-11-17 |
| [Spring Boot Actuator heapdump 暴露导致数据库与系统凭据泄露](web-java-framework-spring-actuator-heapdump-credential-leak.md) | verified | high | 2026-11-05 |
| [Spring Boot Actuator Jolokia 未授权调用 SpringApplicationAdminMXBean#getProperty 读取配置明文（如 security.user.password）](web-java-framework-spring-actuator-jolokia-getproperty-config-disclosure.md) | verified | high | 2026-11-08 |
| [Spring Boot Actuator Jolokia 调 logback JMXConfigurator#reloadByURL：远程 XML 外部实体 XXE 任意文件读取](web-java-framework-spring-actuator-jolokia-logback-reloadbyurl-xxe-file-read.md) | verified | high | 2026-11-08 |
| [Spring Boot Actuator Jolokia 调用 logback JMXConfigurator#reloadByURL：远程 XML 的 insertFromJNDI 触发 JNDI RCE](web-java-framework-spring-actuator-jolokia-logback-reloadbyurl-jndi-rce.md) | verified | high | 2026-11-08 |
| [Spring Boot Actuator Jolokia 调用 Tomcat MBeanFactory#createJNDIRealm + Realm 属性写：rmi lookup 触发 JNDI RCE](web-java-framework-spring-actuator-jolokia-tomcat-createjndirealm-rce.md) | verified | high | 2026-11-08 |
| [Spring Boot Actuator restart + logging.config 指向恶意 logback XML：insertFromJNDI 触发 JNDI 命令执行](web-java-framework-spring-actuator-restart-logging-config-logback-jndi-rce.md) | verified | high | 2026-11-08 |
| [Spring Boot Actuator restart + logging.config 指向远程 .groovy：logback ContextInitializer 加载 Groovy 配置执行命令](web-java-framework-spring-actuator-restart-logging-config-groovy-rce.md) | verified | medium | 2026-11-08 |
| [Spring Boot Actuator restart + spring.datasource.data 加载远程 SQL：H2 CREATE ALIAS 编译 Java 执行命令](web-java-framework-spring-actuator-restart-spring-datasource-data-h2-sql-rce.md) | verified | medium | 2026-11-08 |
| [Spring Boot Actuator 未授权 mappings + env 作攻击面侦察：从隐藏路由拿到 sink，从 jar 清单选型本地 JNDI 工厂 gadget](web-java-framework-spring-actuator-mappings-env-classpath-gadget-recon.md) | verified | high | 2026-11-07 |
| [Spring Boot Devtools 远程重启接口反序列化：X-AUTH-TOKEN 弱/泄露 secret 后 POST 序列化对象，经 JtaTransactionManager readObject 触发 JNDI（BeanFactory + ELProcessor）RCE](web-java-framework-spring-boot-devtools-remote-restart-deserialization-jndi.md) | verified | medium | 2026-11-20 |
| [Spring Boot SnakeYAML 注入拦截器内存马：非 web 线程经 TomcatEmbeddedWebappClassLoader 取 Spring 上下文，parent 加载器 defineClass 跨隔离](web-java-framework-spring-snakeyaml-memshell-thread-context-classloader-bridge.md) | verified | high | 2026-11-15 |
| [Spring Boot ≤1.5.22 / Spring MVC ≤4.3.25 useSuffixPatternMatch 默认开启：/admin. 与 /admin.随机串 绕过 Spring Security 授权](web-java-framework-spring-boot-1-5-suffix-pattern-match-auth-bypass.md) | verified | high | 2026-11-12 |
| [Spring Cloud Config CVE-2020-5410：name/label 穿越 + `#` 锚点截断配置扩展名，native 后端任意文件读取（含 name 侧 %252F 双重编码变体）](cve-2020-5410-spring-cloud-config-native-hash-anchor-extension-traversal.md) | verified | high | 2026-11-22 |
| [Spring Cloud Config Server CVE-2019-3799：path 中 `..%252F` 双编码绕过单次解码检查，file URL 二次解码穿越读任意文件](web-java-framework-spring-cloud-config-cve-2019-3799-double-encode-traversal.md) | verified | high | 2026-12-13 |
| [Spring Cloud Config Server CVE-2020-5405：label 中 `(_)` 还原为 `/` 穿越 native 配置目录读取任意文件](cve-2020-5405-spring-cloud-config-native-path-traversal-file-read.md) | verified | high | 2026-11-20 |
| [Spring Cloud Gateway actuator 路由管理未授权：注册任意 uri 路由并用 RewritePath 改写路径，把网关变成 SSRF 代理](web-java-framework-spring-cloud-gateway-actuator-route-ssrf.md) | verified | high | 2026-11-16 |
| [Spring CVE-2020-5421：`;jsessionid=` 路径参数截断 getOriginatingRequestUri，绕过 CVE-2015-5211 的 RFD 后缀白名单不落 Content-Disposition，实现反射性文件下载](web-java-framework-spring-cve-2020-5421-rfd-jsessionid-bypass.md) | verified | high | 2026-11-20 |
| [Spring MVC + FreeMarker 沙箱逃逸：springMacroRequestContext 重置 TemplateClassResolver](web-java-framework-spring-freemarker-macro-context-resolver-reset.md) | verified | high | 2026-11-05 |
| [Spring MVC @SessionAttributes 会话对象自动绑定：向 @ModelAttribute 处理器追加 answer 请求参数改写会话中 User 对象的密保答案，绕过密保校验重置账号密码](web-java-framework-spring-sessionattributes-modelattribute-autobinding-password-reset.md) | verified | high | 2026-12-22 |
| [Spring MVC Interceptor 内存马：反射注入 adaptedInterceptors](web-java-framework-spring-mvc-interceptor-memshell.md) | verified | high | 2026-11-05 |
| [Spring MVC 数据绑定嵌套属性遍历：从控制器模型类枚举可达 getter/setter 属性路径（探测工具）](web-java-framework-spring-mvc-data-binding-nested-property-enumeration.md) | verified | medium | 2026-11-15 |
| [Spring MVC 表单自动绑定实体（WebDataBinder）：追加表单外 isAdmin/userid 参数实现批量赋值提权](web-java-framework-spring-mvc-form-autobinding-entity-isadmin-mass-assignment.md) | verified | medium | 2026-12-22 |
| [Spring MVC 运行时注册 Controller 内存马（SpEL defineClass 投递）](web-java-framework-spring-mvc-dynamic-controller-memshell.md) | verified | medium | 2026-11-05 |
| [Spring MVC 静态资源 location 为 file 协议且在 Windows 上：URL 编码反斜杠 %5c 目录穿越读取资源目录外任意文件（CVE-2018-1271）](web-java-framework-spring-cve-2018-1271-static-resource-file-windows-backslash-traversal.md) | verified | high | 2026-12-21 |
| [Spring remember-me 无签名 AES-CBC Cookie 伪造 + welcome 接口 SpEL 求值读文件](web-java-framework-spring-rememberme-aes-cookie-spel-injection.md) | verified | high | 2026-11-05 |
| [Spring RequestContextHolder 命令载荷：取当前 request/response，读 cmd 头 Runtime.exec 回显](web-java-framework-spring-requestcontextholder-cmd-header-echo.md) | verified | medium | 2026-11-08 |
| [Spring Security antMatchers("/admin/*") 只匹配单层路径：深层 /admin/xxx/yyy 落入 anyRequest().permitAll() 未授权访问](web-java-framework-spring-security-antmatcher-single-star-path-bypass.md) | verified | medium | 2026-11-11 |
| [Spring Security regexMatchers 正则授权遇 %0d 换行绕过：matcher 不匹配而 MVC 仍路由到 /admin/*（CVE-2022-22978）](web-java-framework-spring-security-regexmatchers-crlf-path-bypass.md) | verified | high | 2026-11-11 |
| [Spring Security regexMatchers 正则未覆盖查询串与末尾斜杠：/admin? 与 /admin/ 绕过授权](web-java-framework-spring-security-regexmatchers-query-trailing-slash-bypass.md) | verified | high | 2026-11-12 |
| [Spring Security WebFlux pathMatchers 缺前导斜杠：安全匹配器 PathPattern 匹配失败而 WebFlux 仍路由，鉴权规则整体失效（CVE-2023-34034）](web-java-framework-spring-security-webflux-pathmatchers-missing-leading-slash-bypass.md) | verified | high | 2026-12-10 |
| [Spring UriComponentsBuilder 解析 host 时被 `[` 截断：白名单校验通过却重定向到 @ 后域名（CVE-2024-22243 开放重定向）](web-java-framework-spring-uricompbuild-bracket-host-open-redirect-cve-2024-22243.md) | verified | high | 2026-12-10 |
| [Spring uriDecode 高位截断“幽灵比特”路径穿越](web-java-framework-spring-ghost-bits-path-traversal.md) | verified | high | 2026-11-04 |
| [Spring WebFlux Controller 内存马：reactive RequestMappingHandlerMapping.registerMapping 动态注册路由](web-java-framework-spring-webflux-reactive-controller-memshell.md) | verified | medium | 2026-11-15 |
| [Spring WebFlux 内存马：替换 FilteringWebHandler.chain 注入恶意 WebFilter](web-java-framework-spring-webflux-filteringwebhandler-memshell.md) | verified | high | 2026-11-05 |
| [Spring WebFlux/Netty 无 Servlet 回显：NettyWebServer→HttpServerConfig.channelGroup→channel.attributes→HttpServerOperations 取 request/response，命令输出写 result 响应头](web-java-framework-spring-webflux-netty-httpserveroperations-header-echo.md) | verified | high | 2026-11-09 |
| [Spring 内存马备用注册面：反射 AbstractHandlerMethodMapping#detectHandlerMethods 扫描并注册任意对象的 @RequestMapping 方法](web-java-framework-spring-abstracthandlermethodmapping-detecthandlermethods-memshell.md) | verified | medium | 2026-11-15 |
| [Spring 内存马备用注册面：反射 AbstractUrlHandlerMapping#registerHandler 把 Controller 实例挂到 URL 路径](web-java-framework-spring-abstracturlhandlermapping-registerhandler-memshell.md) | verified | medium | 2026-11-15 |
| [Spring 拦截器内存马改造为蚁剑/冰蝎可连：preHandle 每请求新建 SecureClassLoader 反射 defineClass 并调用 equals](web-java-framework-spring-interceptor-memshell-antsword-fresh-classloader.md) | verified | high | 2026-11-17 |
| [Spring 自定义鉴权按原始 URI 判断导致路径解析差异绕过](web-java-framework-spring-custom-auth-path-parsing-bypass.md) | verified | high | 2026-11-13 |
| [spring-boot-actuator-logview CVE-2021-21234：/manage/log/view 的 base/filename 路径穿越任意文件读取](web-java-framework-spring-actuator-logview-cve-2021-21234-file-read.md) | verified | high | 2026-11-08 |
| [Spring4Shell（CVE-2022-22965）：Spring MVC 数据绑定 class.module.classLoader 链改写 Tomcat AccessLogValve 写 JSP](web-java-framework-spring-cve-2022-22965-accesslogvalve-webshell.md) | verified | high | 2026-11-07 |
| [SpringBoot ≤2.3.0 alwaysUseFullPath=false：getPathWithinServletMapping 回退 servletPath，%2e%2e 归一化后命中受保护路由绕过 contains 白名单](web-java-framework-spring-alwaysusefullpath-servletpath-fallback-dotdot-bypass.md) | verified | medium | 2026-12-13 |
| [反序列化 TemplatesImpl 落 Spring Controller 内存马：translet 构造器内用 getMappingForMethod 生成 RequestMappingInfo 再 registerMapping](web-java-framework-spring-mvc-memshell-translet-ctor-getmappingformethod.md) | verified | medium | 2026-11-09 |
| [容器化 Spring Boot 默认 native 转发头策略使 X-Forwarded-Proto 成为未校验的 URI scheme，污染 baseUrl 构造](web-java-framework-spring-native-forwarded-header-proto-scheme-injection.md) | verified | medium | 2026-11-08 |
| [文都 OA 匿名白名单 `/info/**` 通配放行：未授权读取 288 条员工 PII 并任意增删改](web-java-framework-spring-oa-anon-urls-info-wildcard-unauth-crud.md) | verified | high | 2026-11-07 |
| [新版 Spring MVC PathPatternsRequestCondition 动态路由内存马](web-java-framework-spring-mvc-pathpattern-memshell.md) | verified | high | 2026-11-05 |
| [暴露的 Eureka 注册中心被恶意实例注册劫持网关流量并捕获登录凭据](web-java-framework-spring-eureka-instance-hijack-credential-capture.md) | verified | high | 2026-11-05 |
| [泛微 E10 运维平台 /sapi/bs/** 通配白名单全局鉴权绕过：未授权 addUser + saveUserRole 添加管理员](web-java-framework-spring-weaver-e10-sapi-bs-wildcard-auth-bypass-admin.md) | verified | high | 2026-11-07 |
| [配置接口双重 URL 解码 + 反斜杠归一化路径穿越：读 application.yml 经 actuator env 下载 heapdump](web-java-framework-spring-config-double-decode-backslash-traversal-heapdump.md) | verified | high | 2026-11-06 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
