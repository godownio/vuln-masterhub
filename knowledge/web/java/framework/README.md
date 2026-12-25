# Java 框架

## 这层是什么

Spring、Struts2、Shiro、Spring Boot 等框架漏洞。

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

- [Spring](spring/README.md) —— Spring Framework/Spring Boot 漏洞与利用。
- [Struts2](struts2/README.md) —— Struts2 OGNL 与历史漏洞。
- [Shiro](shiro/README.md) —— Shiro 反序列化、RememberMe 与密钥问题。

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [Apache Wicket CVE-2024-36522：XSLTResourceStream 构造函数用未加固 TransformerFactory，恶意 XSLT 经 Xalan Java 扩展函数 rt:exec 执行命令](web-java-framework-wicket-cve-2024-36522-xslt-resourcestream-xalan-extension-rce.md) | verified | medium | 2026-12-13 |
| [Blade 框架动态注册 Route 内存马：反射 RouteMatcher.addRoute + register](web-java-framework-blade-route-memshell.md) | verified | high | 2026-11-05 |
| [BladeX /api/blade-log/api/list 低权限读取全量日志：params 明文泄露管理员口令与 refresh_token](web-java-framework-bladex-log-api-list-credential-leak.md) | verified | high | 2026-11-07 |
| [BladeX /api/blade-user/list 只校验登录不校验角色：低权限账号读取管理员账号与联系方式](web-java-framework-bladex-user-list-missing-role-check.md) | verified | high | 2026-11-07 |
| [BladeX 角色/日志接口参数名拼接 updatexml：MySQL XPATH 报错注入回显版本](web-java-framework-bladex-role-list-updatexml-sqli.md) | verified | medium | 2026-11-07 |
| [BootPlus /file/download 未授权任意文件读取：/file/** 不在 Shiro 过滤链中匿名可达，real=true 跳过 getRealPath 直接按绝对路径读文件](web-java-framework-bootplus-download-real-absolute-path-file-read.md) | verified | high | 2026-12-11 |
| [CVE-2026-3672 JeecgBoot /sys/api/getDictItems：字典 WAF 正则与黑名单不对称导致布尔盲注](web-java-framework-jeecgboot-api-dict-waf-regex-sqli.md) | verified | high | 2026-11-05 |
| [DWR plaincall 任意路径未授权调用：/dwr/interface/*.js 枚举方法签名后执行无参 getSMTPConfig 泄露 SMTP 凭据](web-java-framework-dwr-plaincall-interface-js-unauth-config-leak.md) | verified | high | 2026-11-08 |
| [DWR 暴露上传方法（InputStream+fileName）未校验后缀：plaincall multipart 调用把 fileName 改成 .jsp 直写 WebShell](web-java-framework-dwr-plaincall-upload-inputstream-webshell.md) | verified | high | 2026-11-20 |
| [DWR 未授权方法调用触发 SQL 异常：BadSqlGrammarException/MySQLSyntaxErrorException 回显完整 SQL 语句与表列名](web-java-framework-dwr-sql-exception-full-statement-disclosure.md) | verified | high | 2026-11-08 |
| [DWR 组件 debug 索引暴露：按 dwr.xml allow 列表构造 /dwr/exec 请求未授权调用服务端方法](web-java-framework-dwr-debug-index-exec-unauth-method-invoke.md) | verified | high | 2026-11-08 |
| [DWR 调用报文复杂参数构造：c0-eN 引用变量 + array:[reference:c0-e1,…] + Object_Object:{字段:reference:c0-eN}，配 /dwr/ 模块列表与 /dwr/test/<类> 测试页枚举后对任意暴露方法造合法调用](web-java-framework-dwr-plaincall-complex-array-object-param-construction.md) | verified | high | 2026-12-21 |
| [Feign 路径参数编码差异：%2F 被还原为 / 造成 ../ 穿越，二次 URL 编码借后端 ActionServlet 二次解码注入 OGNL](web-java-framework-feign-path-param-encoded-slash-traversal-double-decode-ognl.md) | verified | high | 2026-11-14 |
| [FormService 反射分发未强制 isAccessible：service 参数可匿名调用服务类任意 public 方法](web-java-framework-formservice-reflection-dispatch-unauth.md) | verified | high | 2026-11-07 |
| [GWT-RPC 隐藏服务方法可达导致未授权命令执行](web-java-framework-gwt-rpc-hidden-method-authz-rce.md) | verified | high | 2026-11-04 |
| [Java *.do 过滤器按 URL 反射调用任意 Action 方法导致未授权 SQL 注入](web-java-framework-do-filter-reflection-dispatch.md) | verified | high | 2026-11-04 |
| [Java 展现框架 loadConst 接口路径穿越：country 参数拼入 i18n 资源文件名，../ 穿越 + %00 截断 .properties 后缀读取任意文件（旧 JDK NUL 截断）](web-java-framework-loadconst-country-path-traversal-null-byte-file-read.md) | verified | medium | 2026-12-21 |
| [JDK 21 虚拟线程默认空名导致以线程名为键的上下文串扰与跨租户越权](web-java-framework-virtual-thread-empty-name-context-crosstalk.md) | verified | medium | 2026-11-04 |
| [JeecgBoot /sys/dict/loadTreeData 时间盲注：FUN_SLEEP 校验早于 toLowerCase，大写 SLEEP 直接绕过](web-java-framework-jeecgboot-loadtreedata-uppercase-sleep-time-blind-sqli.md) | verified | high | 2026-12-10 |
| [JeecgBoot 3.7.2 拖拽数据集 getTotalData 的 concat 黑名单绕过：字段名改用「username,password,salt」多列裸写，渲染后仍是多列输出](web-java-framework-jeecgboot-jimureport-comma-field-concat-check-bypass.md) | verified | high | 2026-11-07 |
| [JeecgBoot 3.8.3 /airag/flow/debug：任意用户提交 Groovy 脚本节点导致命令执行](web-java-framework-jeecgboot-airag-flow-debug-groovy-rce.md) | verified | high | 2026-11-05 |
| [JeecgBoot DictQueryBlackListHandler 表别名绕过：sys_user t 被洗成 sys_usert 逃过黑名单，普通用户越权读管理员口令](web-java-framework-jeecgboot-dict-table-alias-blacklist-bypass-admin.md) | verified | high | 2026-12-10 |
| [JeecgBoot getDictItems filterSql ${} 拼接：黑名单漏 #/or，布尔盲注窃取用户与口令哈希](web-java-framework-jeecgboot-dict-filter-sql-injection.md) | verified | high | 2026-11-05 |
| [JeecgBoot NgAlain getDictItemsByTable 路径变量 ${table}/${key}/${value} 注入：配合 Shiro /**/*.js 匿名后缀未授权读取 sys_user](web-java-framework-jeecgboot-ngalain-getdictitemsbytable-pathvariable-sqli.md) | verified | high | 2026-11-12 |
| [JeecgBoot ≤3.4.0 验证码 Redis Key 复用导致任意用户注册](web-java-framework-jeecgboot-captcha-redis-key-reuse-register.md) | verified | high | 2026-11-05 |
| [JeecgBoot 字典接口 SQL 注入：黑名单 select%0a/current_user/innodb_table_stats 绕过与未过滤透传](web-java-framework-jeecgboot-dict-blacklist-bypass-sqli.md) | verified | high | 2026-11-05 |
| [JeecgBoot 拖拽数据集 /drag/onlDragDatasetHead/getTotalData 未授权：tableName 与 config.fieldName 经 FreeMarker 模板拼入 SELECT，直接读取用户口令列](web-java-framework-jeecgboot-drag-gettotaldata-freemarker-sqli.md) | verified | high | 2026-11-07 |
| [JeecgBoot 注册接口+FUZZ 出的 addSysUserRole 接口自助提权管理员](web-java-framework-jeecgboot-register-addsysuserrole-admin-escalation.md) | verified | high | 2026-11-08 |
| [JFinal ActionMapping.mapping 直接 put 伪造 Action：手搓 Action 对象注册 /controllershell 路由执行任意命令](web-java-framework-jfinal-actionmapping-route-memshell.md) | verified | high | 2026-11-08 |
| [JFinal denyAccessJsp 拦截 .jsp 直接访问：URL 编码扩展名 %6a%73%70 绕过并执行已写入 JSP](web-java-framework-jfinal-denyaccessjsp-url-encoding-bypass.md) | verified | high | 2026-11-12 |
| [JFinal Handler.next 单链表插桩：把恶意 Handler 插到 ActionHandler 之前，按路径前缀命中任意请求执行命令](web-java-framework-jfinal-handler-next-chain-memshell.md) | verified | high | 2026-11-08 |
| [JFinal 既有 Action 的 interceptors 字段替换：给指定路由（如 /hello）挂恶意 Interceptor，只有该路径带 cmd 参数才执行](web-java-framework-jfinal-action-interceptors-field-memshell.md) | verified | high | 2026-11-08 |
| [Micronaut Filter 内存马：Netty 线程 ThreadLocal 反查 RouteExecutor，向 DefaultRouter.alwaysMatchesHttpFilters 注入 HttpServerFilter](web-java-framework-micronaut-filter-memshell-alwaysmatcheshttpfilters.md) | verified | medium | 2026-12-10 |
| [Mojarra JSF 资源接口 CVE-2013-3827：/javax.faces.resource.../WEB-INF/web.xml.seam 与 ?ln=.. 两种 .. 路径穿越任意文件读取](web-java-framework-mojarra-cve-2013-3827-faces-resource-path-traversal.md) | verified | high | 2026-12-21 |
| [MyBatis-Plus ≤3.5.6 UpdateWrapper.eq 列名未过滤：用户可控列名直拼 WHERE 触发 SQL 注入（CVE-2024-35548）](web-java-framework-mybatis-plus-updatewrapper-column-sqli.md) | verified | high | 2026-11-09 |
| [OFCMS/JFinal ActionHandler 剥离 .jsp/.html/.json 后缀但 static/ 路径直接放行：任意文件写要把 webshell 落到 static 目录才被容器解析](web-java-framework-jfinal-ofcms-actionhandler-suffix-strip-static-exclusion-webshell.md) | verified | medium | 2026-12-16 |
| [Pear Admin Boot 2.0.2 /system/dictData/getDictItems/{dictCode}：三段式 dictCode 直入 ${table}/${text}/${code}，无 WHERE 也能回显 user()（CVE-2024-6241）](web-java-framework-pear-admin-boot-getdictitems-table-text-code-sqli.md) | verified | high | 2026-11-08 |
| [PIGX 微服务框架默认 OAuth2 客户端凭据 pig:pig：Swagger api-docs 泄露后台接口后，Basic Base64(pig:pig) + TENANT-ID 1 + client_credentials 换 access_token](web-java-framework-pigx-default-oauth2-client-credentials-swagger-token.md) | verified | high | 2026-12-25 |
| [Restlet Filter 内存马：反射 Router.routes 按 template.pattern 定位 TemplateRoute，setNext 替换为恶意 Filter](web-java-framework-restlet-route-setnext-filter-memshell.md) | verified | high | 2026-12-13 |
| [Restlet 路由内存马：反射 getContext().child→Application.inboundRoot 取 Router 后 attach 恶意 ServerResource](web-java-framework-restlet-router-attach-memshell.md) | verified | high | 2026-12-13 |
| [RichFaces 3.3.3.Final CVE-2013-2165：/a4j/g 全局资源 URL 的 /DATA/ 段解密后无白名单 ObjectInputStream.readObject，ysoserial 载荷直接 RCE](web-java-framework-richfaces-cve-2013-2165-a4j-data-deserialization.md) | verified | high | 2026-12-21 |
| [RichFaces CVE-2018-14667：/DATA/ 反序列化白名单放行 UserResource$UriData，mediaOutput 资源路径上 ValueExpression 求值 EL 致 RCE](web-java-framework-richfaces-cve-2018-14667-userresource-el-rce.md) | verified | high | 2026-12-20 |
| [RichFaces RF-14310：/DATA/ 资源反序列化白名单放行 Paint2DResource$ImageData，_paint MethodBinding 的 EL 注入 RCE](web-java-framework-richfaces-rf14310-paint2d-data-deser-el-rce.md) | verified | high | 2026-11-16 |
| [RuoYi 4.5.0 /common/download/resource 路径穿越任意文件读取](web-java-framework-ruoyi-download-resource-path-traversal.md) | verified | high | 2026-11-05 |
| [RuoYi 定时任务调用 RuoYiConfig.setProfile 改写上传目录后 /common/download/resource 无穿越符任意文件读取（CVE-2023-27025）](web-java-framework-ruoyi-setprofile-download-resource-arbitrary-read.md) | verified | high | 2026-11-11 |
| [RuoYi-fast 4.7.3 定时任务白名单只查全限定类名：Bean 名 jdbcTemplate 绕过黑白名单调 execute 执行任意 SQL，并用 MySQL 预处理 + hex 规避参数截断](web-java-framework-ruoyi-473-job-bean-jdbctemplate-arbitrary-sql.md) | verified | high | 2026-11-15 |
| [RuoYi-Vue-Plus <=5.4.0 sendMessageWithAttachment 任意文件读取：filePath 可控附件经邮件外带](web-java-framework-ruoyi-vue-plus-sendmessagewithattachment-arbitrary-file-read.md) | verified | high | 2026-11-07 |
| [Sa-Token URL 过滤不全：checkRequestPath 只防 ./ 与编码、不防分号，后缀放行规则可用 /acc/isLogin;.js 绕过鉴权](web-java-framework-satoken-url-filter-semicolon-suffix-exclude-bypass.md) | verified | high | 2026-12-13 |
| [Solon <=3.0.8 静态文件映射未过滤 ../：/assets/ 前缀拼接路径穿越读任意文件（CVE-2025-1584）](web-java-framework-solon-staticfiles-path-traversal-arbitrary-file-read.md) | verified | high | 2026-11-08 |
| [Solon 框架 Filter 内存马：静态块反射 Context.current 链路取 ChainManager 并 addFilter 执行 cmd](web-java-framework-solon-filter-memshell-chainmanager-reflect.md) | verified | high | 2026-11-07 |
| [Solon 路由内存马：Context.current 反查 AppContext，反射 RouterDefault.add 注册 ActionDefault 路由](web-java-framework-solon-route-memshell-routerdefault-add.md) | verified | medium | 2026-11-08 |
| [Undertow 运行中定位任意 Filter 实例：当前线程 ThreadLocalMap → ServletRequestContext → deployment.lifecycleObjects → ManagedFilter.filter](web-java-framework-undertow-managedfilter-threadlocal-lifecycle-locate.md) | verified | high | 2026-11-08 |
| [XFire /services/* 被认证 Filter 前缀白名单放行：SOAP 终点未授权调用 serviceClass 公共方法](web-java-framework-xfire-services-filter-whitelist-unauth-invoke.md) | verified | high | 2026-11-08 |
| [内存马定位：从当前线程对象图按字段名 BFS 搜索框架内部注册表（ChainManager/_router/RouterDefault）](java-memshell-thread-object-graph-field-search.md) | verified | medium | 2026-11-08 |
| [普元 EOS 默认配置未授权暴露 REST /rest/services/* 与 WebService WS*ManagerService 接口](web-java-framework-eos-default-rest-ws-unauth-exposure.md) | verified | high | 2026-11-12 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
