# SpEL

## 这层是什么

Spring Expression Language 注入与利用。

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
| [CVE-2017-8046 的 SpEL setValue 语法约束：JSON Patch path 以 / 或 [] 收尾才进入 CompoundExpression/Indexer 求值；op test 走 getValue 但被 evaluateValueFromTarget 先行报错（Spring Data REST）](web-java-expression-spel-spring-data-rest-cve-2017-8046-setvalue-indexer-test-branch.md) | verified | medium | 2026-12-22 |
| [CVE-2018-1273 Spring Data Commons：MapDataBinder 把表单参数名当 SpEL 解析，方括号属性校验剥离后可绕过并 RCE](web-java-expression-spel-spring-data-commons-cve-2018-1273-mapdatabinder-propertyname-rce.md) | verified | high | 2026-11-16 |
| [CVE-2022-22947 纯 WebFlux 内存马：SpEL defineClass 投递 WebFilter 马并替换 FilteringWebHandler.chain（无需 MVC）](web-java-expression-spel-spring-cloud-gateway-22947-webflux-filtermemshell.md) | verified | high | 2026-11-14 |
| [CVE-2022-22963 Spring Cloud Function routing-expression 头 SpEL 注入：/functionRouter 未授权命令执行](web-java-expression-spel-spring-cloud-function-cve-2022-22963-routing-expression-rce.md) | verified | high | 2026-11-13 |
| [CVE-2022-22980 Spring Data MongoDB：@Query/@Aggregation 中 SpEL 表达式以 ?0 引用方法参数，参数值被拼入表达式文本二次求值导致 SpEL 注入 RCE](web-java-expression-spel-spring-data-mongodb-cve-2022-22980-query-placeholder-rce.md) | verified | high | 2026-11-15 |
| [DataGear 数据行值 #{...} 被 SpEL 求值：SQL 插入触发命令执行与列长限制绕过](web-java-expression-spel-datagear-row-expression-rce.md) | verified | high | 2026-11-05 |
| [JWT 密钥泄露伪造身份 + 路径穿越上传 Thymeleaf 模板：dynamic-template 渲染读取环境变量](web-java-expression-spel-jwt-leak-upload-thymeleaf-template-rce.md) | verified | high | 2026-11-07 |
| [RuoYi 4.7.1 CacheController/DemoFormController fragment 直拼视图名：Thymeleaf 3.0.12 T 空白绕过 SSTI](web-java-expression-spel-ruoyi-471-thymeleaf-cache-demoform-fragment-ssti.md) | verified | high | 2026-11-15 |
| [RuoYi Thymeleaf 片段注入的四个入口与逐字符 %hex 编码投递：用 header() 包裹 SpEL、以响应含端点名作为黑盒命中 oracle](web-java-expression-spel-ruoyi-thymeleaf-fragment-four-endpoint-hex-probe.md) | verified | medium | 2026-11-09 |
| [RuoYi Thymeleaf 片段表达式 SSTI 与双美元绕过](web-java-expression-spel-ruoyi-thymeleaf-fragment-ssti.md) | verified | high | 2026-11-04 |
| [SimpleEvaluationContext 只读绑定仍调用 getter：SpEL 属性 outputProperties 触发 TemplatesImpl 字节码加载 RCE](web-java-expression-spel-simplecontext-property-getter-templatesimpl-rce.md) | verified | high | 2026-11-07 |
| [SimpleEvaluationContext 数组赋值经 ObjectToObjectConverter 调用构造器：ClassPathXmlApplicationContext 加载远程 XML RCE](web-java-expression-spel-simplecontext-array-assignment-objectconverter-constructor-rce.md) | verified | high | 2026-11-07 |
| [SpEL 关键字与字符过滤绕过：ScriptEngine 内联、字符数组、Base64 与反射](web-java-expression-spel-waf-bypass-scriptengine-reflection.md) | verified | medium | 2026-11-05 |
| [SpEL 无回显注入：Scanner 读进程输出、StreamUtils 写响应与 DNS/HTTP 外带](web-java-expression-spel-no-echo-exfil-streamutils.md) | verified | high | 2026-11-05 |
| [SpEL 无引号字符构造与 request 内置对象反射执行](web-java-expression-spel-request-builtin-noquote-string-construction.md) | verified | medium | 2026-11-18 |
| [SpEL 注入改写 systemProperties['user.home']：重定向应用读取路径实现任意文件读取](web-java-expression-spel-systemproperties-user-home-file-read.md) | verified | high | 2026-11-07 |
| [SpEL 禁用 T()/new 时用反射链构造对象并注入内存马](web-java-expression-spel-restricted-reflection-memshell.md) | verified | high | 2026-11-04 |
| [SpEL 表达式 WAF 绕过：Tokenizer 会跳过 \u0000/\r/\n/\t/空格，可在 token 间插控制字符并利用 java.lang 默认前缀写短类名 Runtime](web-java-expression-spel-tokenizer-control-char-javalang-short-name-waf-bypass.md) | verified | high | 2026-11-15 |
| [SpEL 表达式长度受限：SerializationUtils.deserialize 短表达式入口 + request 体 XMLDecoder 二次加载内存马](web-java-expression-spel-serializationutils-deserialize-length-limit-memshell.md) | verified | medium | 2026-12-13 |
| [SpEL/ProcessBuilder 注入受双引号与空格限制时的两段式落地：先 ProcessBuilder 调 wget 把 msfvenom 的 reverse_python 脚本下到 Tomcat 进程当前目录，再 ProcessBuilder 调 /bin/bash 执行该脚本拿反弹 shell](web-java-expression-spel-processbuilder-restricted-quote-space-wget-shell-staging.md) | verified | high | 2026-12-21 |
| [Spring AI SimpleVectorStore 过滤键未转义 SpEL 注入：闭合 #metadata 字符串实现无认证 RCE（CVE-2026-22738）](web-java-expression-spel-spring-ai-simplevectorstore-filter-key-rce.md) | verified | high | 2026-11-06 |
| [Spring Boot Whitelabel Error Page 递归解析 ${} 并交给 SpEL：参数值进入默认错误页导致命令执行](web-java-framework-spring-whitelabel-error-page-spel-injection.md) | verified | medium | 2026-11-08 |
| [Spring Cloud Gateway actuator 路由创建 SpEL 注入命令执行（CVE-2022-22947）](web-java-expression-spel-spring-cloud-gateway-22947-actuator-route-rce.md) | verified | high | 2026-11-05 |
| [Spring Cloud Gateway CVE-2022-22947 SpEL 投递内存马：ReflectUtils.defineClass + MLet 类加载器 + doInject 注册路由](web-java-expression-spel-spring-cloud-gateway-22947-defineclass-mlet-memshell.md) | verified | high | 2026-11-10 |
| [Spring Cloud Gateway CVE-2025-41243 属性写读取 Environment 配置并置 H2 Console 打 JNDI](web-java-expression-spel-spring-cloud-gateway-property-write-env-h2-rce.md) | verified | high | 2026-11-05 |
| [Spring Cloud Gateway SpEL 属性写 + 方法名兜底调用链实现任意文件读取](web-java-expression-spel-spring-cloud-gateway-property-method-chain.md) | verified | high | 2026-11-05 |
| [Spring Data REST PATCH JSON Patch path 字段 SpEL 注入 RCE（CVE-2017-8046）：PatchOperation 把 path/from 解析成 SpEL 表达式，求值时 T(java.lang.Runtime).getRuntime().exec 执行命令](web-java-expression-spel-spring-data-rest-cve-2017-8046-patch-path-rce.md) | verified | medium | 2026-12-20 |
| [Spring Messaging STOMP selector SpEL 注入 RCE（CVE-2018-1270）](web-java-expression-spel-spring-messaging-stomp-selector-rce.md) | verified | medium | 2026-11-05 |
| [Spring Web Flow CVE-2017-4971：Model 数据绑定把表单字段名当 SpEL 求值（addEmptyValueMapping 处）→ 确认请求追加 `_(new java.lang.ProcessBuilder(...)).start()=iswin` 参数即 RCE](web-java-expression-spel-spring-webflow-cve-2017-4971-addemptyvaluemapping-rce.md) | verified | high | 2026-12-21 |
| [Thymeleaf 3.0.12 受限 SpEL 的 new 关键字大小写绕过：nEw/NeW 骗过 containsSpELInstantiationOrStatic](web-java-expression-spel-thymeleaf-312-new-keyword-case-bypass.md) | verified | high | 2026-11-15 |
| [Thymeleaf 3.0.12 受限 SpEL 的 T( 静态访问检测绕过：T 与 ( 之间插入空格/换行/制表符](web-java-expression-spel-thymeleaf-312-typestatic-whitespace-bypass.md) | verified | high | 2026-11-08 |
| [Thymeleaf 3.0.12 视图名预处理 SSTI 绕过：URI 分号与 Spring cached path 归一化差异骗过 checkViewNameNotInRequest](web-java-expression-spel-thymeleaf-312-viewname-check-semicolon-bypass.md) | verified | high | 2026-11-08 |
| [Thymeleaf 3.0.15 模板文件可写内联表达式 RCE：java 类名 12 黑名单与 OptionHelper 跳板绕过](web-java-expression-spel-thymeleaf-3015-acl-blacklist-optionhelper-bypass.md) | verified | high | 2026-12-13 |
| [Thymeleaf 3.1.2 类型黑名单绕过：非 c/j/o/s 包直接放行 + 借第三方反射实例化 API 套娃执行 SpEL/EL](web-java-expression-spel-thymeleaf-312-istypeallowed-prefix-blacklist-bypass.md) | verified | medium | 2026-11-08 |
| [Thymeleaf SSTI 禁用 T() 时用](web-java-expression-spel-thymeleaf-strings-reflection-file-read.md) | verified | high | 2026-11-06 |
| [Thymeleaf URI 路径默认视图名 SSTI：void Controller 走 applyDefaultViewName 取请求路径，stripFilenameExtension 后缀截断与 ::xxx.yy 绕过](web-java-expression-spel-thymeleaf-uripath-default-viewname-ssti.md) | verified | high | 2026-11-16 |
| [Thymeleaf 主题名存储型 SSTI：后台写入 __${...}__ 主题，首页拼接模板路径触发命令执行](web-java-expression-spel-thymeleaf-theme-name-stored-ssti.md) | verified | high | 2026-11-05 |
| [Thymeleaf 拼接视图名 Fragment 注入：前后缀夹住输入时必须 __${...}__ 预处理的 SSTI](web-java-expression-spel-thymeleaf-viewname-concat-fragment-ssti.md) | verified | high | 2026-11-17 |
| [Thymeleaf 片段选择器注入：:: 之后部分被二次表达式解析导致命令执行](web-java-expression-spel-thymeleaf-fragment-selector-ssti.md) | verified | high | 2026-11-17 |
| [Thymeleaf 视图名预处理 SSTI：__${...}__::x 读取文件与 Runtime.exec](web-java-expression-spel-thymeleaf-viewname-preprocessing-ssti.md) | verified | high | 2026-11-04 |
| [用户输入进入 SpelExpressionParser 导致 SpEL 注入命令执行](web-java-expression-spel-injection-to-rce.md) | verified | high | 2026-11-05 |
| [经 URL 路径投递 SpEL defineClass 内存马：URL-safe Base64、方括号编码与 Tomcat 9 路径字符约束](web-java-expression-spel-url-path-defineclass-memshell-tomcat-encoding.md) | verified | high | 2026-11-15 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
