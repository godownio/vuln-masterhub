# Shiro

## 这层是什么

Shiro 反序列化、RememberMe 与密钥问题。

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
| [Actuator heapdump 泄露 Shiro rememberMe 密钥与内置账号，伪造 admin 身份](web-java-framework-shiro-actuator-heapdump-key-account-forgery.md) | verified | high | 2026-11-06 |
| [Java Agent 改写 AbstractRememberMeManager#getDecryptionCipherKey：运行期替换 Shiro rememberMe 密钥](web-java-framework-shiro-agent-hook-getdecryptioncipherkey-replace-key.md) | verified | medium | 2026-11-17 |
| [Shiro /**/*.js 匿名规则与 Spring @PathVariable 语义差异：伪造静态后缀绕过 JWT](web-java-framework-shiro-static-suffix-anon-pathvariable-bypass.md) | verified | high | 2026-11-05 |
| [Shiro /hello/%2e 尾点段绕过：Shiro 归一化为 /hello 命中 anon，Spring Boot >2.3.0 仍路由到 /hello/{name}（CVE-2020-17510）](web-java-framework-shiro-dot-segment-spring-path-bypass.md) | verified | medium | 2026-11-15 |
| [Shiro 1.2.4 rememberMe 直接 CC5 数组类解析失败：投递 JRMPClient 回连 JRMPListener，借 RMI LoaderHandler/WebappClassLoader 二次反序列化打通](web-java-framework-shiro-rememberme-jrmp-webapp-classloader-bridge.md) | verified | high | 2026-11-22 |
| [Shiro 1.4.0 版本号"已验证安全"仍中招：配置文件里自设 cipherKey（短字符串 copyOf 补齐 16 字节）让 rememberMe 依旧可伪造，审计必须查密钥来源而非只看版本](web-java-framework-shiro-configured-weak-cipherkey-rememberme-rce.md) | verified | high | 2026-11-20 |
| [Shiro 1.7.1 默认密钥 + AES-GCM rememberMe：跨 JDK 构造 commons-collections4 CC2 链写文件回显](web-java-framework-shiro-rememberme-aes-gcm-cc2-cross-jdk.md) | verified | high | 2026-11-06 |
| [Shiro anon 通配目录 + ..;/ 路径穿越绕过鉴权：未授权访问后台备份下载 fileName 路径穿越，实现前台任意文件下载](web-java-framework-shiro-anon-wildcard-dotdot-semicolon-unauth-file-download.md) | verified | high | 2026-11-16 |
| [Shiro JndiLdapContextFactory 未校验空凭据：LDAP 未认证绑定以空用户名/空密码绕过登录（CVE-2014-0074）](web-java-framework-shiro-ldap-empty-credentials-bypass.md) | verified | medium | 2026-11-15 |
| [Shiro RegExPatternMatcher 未启用 DOTALL：%0a/%0d 让正则 . 不匹配导致鉴权绕过（CVE-2022-32532）](web-java-framework-shiro-regex-matcher-dot-newline-bypass.md) | verified | high | 2026-11-15 |
| [Shiro rememberMe 8KB 头限制绕过：两段式 ShellLoader 从 POST 加载内存马类](web-java-framework-shiro-rememberme-two-stage-memshell-loader.md) | verified | high | 2026-11-05 |
| [Shiro rememberMe 单请求注入 Filter 内存马：TemplatesImpl 静态块自注册 ApplicationFilterConfig（Tomcat 8.5 < 8.5.78）](web-java-framework-shiro-rememberme-filter-memshell-static-block.md) | verified | high | 2026-11-12 |
| [Shiro rememberMe 单请求注入 Tomcat Listener 内存马：AbstractTranslet+ServletRequestListener 双继承构造器自注册，POST body 分段加载大代码](web-java-framework-shiro-rememberme-listener-memshell-self-register.md) | verified | high | 2026-11-17 |
| [Shiro rememberMe 反序列化 + Spring RequestContextHolder 两段式投递 Interceptor 内存马](web-java-framework-shiro-rememberme-spring-interceptor-memshell-classdata.md) | verified | medium | 2026-11-13 |
| [Shiro rememberMe 反序列化被拦截：改用非标准 HTTP 方法绕过安全产品，405 由 MVC 返回但 Shiro 过滤器已反序列化](web-java-framework-shiro-http-method-waf-bypass.md) | verified | medium | 2026-11-09 |
| [Shiro rememberMe 复用 CVE-2020-2555 链：ScriptEngineManager JS eval 在 WebLogic 上执行代码](web-java-framework-shiro-rememberme-cve-2020-2555-scriptengine-rce.md) | verified | high | 2026-11-17 |
| [Shiro rememberMe 数组类解析失败：改用无数组的 CC6+单 InvokerTransformer+TemplatesImpl 链](web-java-framework-shiro-classresolving-inputstream-no-array-cc-chain.md) | verified | high | 2026-11-13 |
| [Shiro rememberMe 流量复盘：默认密钥解密、AbstractTranslet 内存马与 DNS 外带](web-java-framework-shiro-rememberme-pcap-memshell-dns-exfil.md) | verified | high | 2026-11-07 |
| [Shiro rememberMe 被 WAF 限制在约 3500 字符无法塞入内存马时：生成端用 Javassist 动态构造仅带构造函数的极小 AbstractTranslet 类压缩字节码，再走 Shiro 自带 CB 链打入](web-java-framework-shiro-rememberme-javassist-minimal-translet-cookie-limit.md) | verified | high | 2026-12-11 |
| [Shiro rememberMe 载荷超过 8KB 请求头上限被拒时：反射定位 Tomcat Connector→ConnectionHandler.global→RequestInfo.req→Http11InputBuffer.headerBufferSize 改写为 10000 并 setMaxHttpHeaderSize，抬升头限制后重投内存马](web-java-framework-shiro-rememberme-header-size-reflect-raise-limit-memshell.md) | verified | high | 2026-11-14 |
| [Shiro rememberMe 错误统一返回 deleteMe 使 721 oracle 失效时：合法 cookie 后追加 IV+测试块，借反序列化忽略尾随数据重建填充预言](web-java-framework-shiro-721-appended-block-oracle.md) | verified | medium | 2026-12-14 |
| [Shiro WebUtils.getRequestUri 读取 AJP 注入的 javax.servlet.include.request_uri + 分号截断：/;/admin/page 让 ACL 看到 / 而 Spring 路由到 /admin/page（SHIRO-760）](web-java-framework-shiro-ajp-include-request-uri-acl-bypass.md) | verified | high | 2026-11-22 |
| [Shiro 与 Spring 路径解析差异导致鉴权绕过（分号、编码与 trim）](web-java-framework-shiro-spring-path-auth-bypass.md) | verified | medium | 2026-11-05 |
| [Shiro 分号路径绕过访问 uploadify uploadFile.jsp：uploadPath 走查询参数 + multipart 任意 JSP 上传 getshell](shiro-semicolon-bypass-uploadify-uploadfile-jsp-webshell.md) | verified | medium | 2026-11-20 |
| [Shiro 反序列化注入的 Filter 内存马承载冰蝎流量：doFilter 内 AES 解密 + 反射 defineClass + HashMap 伪造 pageContext](web-java-framework-shiro-behinder-filter-memshell-protocol-bridge.md) | verified | high | 2026-11-16 |
| [Shiro 尾斜杠二次匹配改写 URI：/admin/page/ 先命中 /admin/* 后按去尾路径取到 anon 规则（CVE-2021-41303）](web-java-framework-shiro-trailing-slash-rule-order-anon-bypass.md) | verified | high | 2026-11-15 |
| [Shiro 自定义 Realm 在 doGetAuthenticationInfo 中提前把 User 写入 Session：已登录用户用错误密码再登他人账号，登录失败但 Session 身份被覆盖，可切换为受害者身份越权](web-java-framework-shiro-realm-authinfo-session-user-overwrite-failed-login.md) | verified | high | 2026-12-15 |
| [Shiro 请求 URI/ContextPath 未标准化鉴权绕过：/./ 与 /x/../context 穿越（CVE-2010-3863、CVE-2016-6802）](web-java-framework-shiro-uri-contextpath-normalization-auth-bypass.md) | verified | high | 2026-11-15 |
| [Shiro-550 硬编码 AES 密钥导致 rememberMe 反序列化 RCE](web-java-framework-shiro-550-hardcoded-key-deserialization.md) | verified | high | 2026-11-18 |
| [Shiro-721 对 rememberMe AES-CBC 做 Padding Oracle 伪造恶意 Cookie](web-java-framework-shiro-721-padding-oracle.md) | verified | high | 2026-11-05 |
| [手工构造 Shiro-550 rememberMe 载荷：AES-CBC 加密与密钥判定](web-java-framework-shiro-550-manual-rememberme-payload.md) | verified | high | 2026-11-18 |
| [运行时反射替换 Shiro rememberMe 密钥：ShiroFilterFactoryBean→securityManager→rememberMeManager 改 encryption/decryptionCipherKey](web-java-framework-shiro-runtime-reflect-replace-rememberme-cipherkey.md) | verified | medium | 2026-11-16 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
