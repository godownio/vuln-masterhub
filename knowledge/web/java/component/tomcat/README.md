# Tomcat

## 这层是什么

Tomcat 漏洞、Session 与文件处理。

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
| [Axis2 1.7.x 高版本 AAR getshell：`;/` 路径参数绕过隐藏后台 + admin/axis2 弱口令 + 改 services.xml MEP 命名空间修复 info() 报错](web-java-component-tomcat-axis2-17x-services-xml-mep-namespace-aar-rce.md) | verified | high | 2026-11-13 |
| [CVE-2024-21733：Content-Length 比实际 body 多 1 让 Tomcat 400 错误回显上一请求 POST body（postData 缓冲残留泄露）](web-java-component-tomcat-cve-2024-21733-content-length-residual-body-leak.md) | verified | high | 2026-12-13 |
| [Git 仓库提交历史泄露 Tomcat Manager 凭据 + /manager/status/..;/html 绕过反代 403 部署 WAR](web-java-component-tomcat-manager-status-semicolon-proxy-bypass-gitbucket-leak.md) | verified | medium | 2026-11-16 |
| [InvokerServlet 暴露未映射 BshServlet：/servlet/bsh.servlet.BshServlet 的 bsh.script 直接执行命令](web-java-component-tomcat-invoker-servlet-bshservlet-beanshell-rce.md) | verified | high | 2026-11-09 |
| [InvokerServlet 直调 AxisAdminServlet：首斜杠/尾斜杠解析差异让未映射 Axis2 控制台完成登录与 aar 部署 RCE](web-java-component-tomcat-invoker-servlet-axisadmin-aar-upload-rce.md) | verified | high | 2026-11-09 |
| [Java 备份/恢复链路：jtar 写 tar 头时 char 截断成 byte，中文后缀被压成 .jsp 落进 WEB-INF/views](web-java-component-tomcat-jtar-tar-name-byte-truncation-jsp-upload.md) | verified | medium | 2026-11-08 |
| [jshERP v3.6 补丁绕过：原始 URI 前缀白名单 + Tomcat 分号路径参数归一化差异，未授权建管理员后 pf4j 插件 RCE](web-java-component-jsherp-filter-prefix-normalization-plugin-rce.md) | verified | high | 2026-11-05 |
| [Listener 内存马调用 request.getParameter 提前耗尽 CoyoteInputStream：Jersey MultivaluedMap 收不到表单参数，改用 URI/User-Agent 做 gate](web-java-component-tomcat-listener-memshell-getparameter-body-consumed.md) | verified | high | 2026-11-08 |
| [Tomcat 6.0.0–6.0.20 Windows 安装版 admin 默认空密码（CVE-2009-3548）：登录 manager 部署 WAR 获取 WebShell](web-java-component-tomcat-cve-2009-3548-windows-installer-admin-blank-password.md) | verified | medium | 2026-12-22 |
| [Tomcat 6/7/8/9 无 request 场景获取 StandardContext：遍历线程组经 Acceptor/StandardEngine 反射到 Engine→Host→Context，并用 coyote Request 的 serverName/uri 匹配应用](web-java-component-tomcat-standardcontext-threadgroup-acceptor-all-version.md) | verified | high | 2026-11-17 |
| [Tomcat 7/8/9 无 request 回显：经 modeler Registry(MBeanServer) 取 GlobalRequestProcessor 的 RequestGroupInfo 遍历活跃 Request](web-java-component-tomcat-registry-globalrequestprocessor-active-request-echo.md) | verified | medium | 2026-12-11 |
| [Tomcat 8 回显链：从 Acceptor 线程反射到 RequestGroupInfo.processors 的活跃 Request，getNote(1) 取 catalina Request 后 getResponse().getWriter() 输出](web-java-component-tomcat8-echo-chain-requestgroupinfo-getnote-writer.md) | verified | high | 2026-11-14 |
| [Tomcat 8.5.78+ WebappClassLoaderBase#getResources() 恒返回 null：TCCL 取 StandardContext 的内存马注入路径失效与版本边界](web-java-component-tomcat-webappclassloader-getresources-null-context.md) | verified | high | 2026-11-12 |
| [Tomcat 9.0.97 CVE-2024-50379 大小写文件系统条件竞争：上传 JSP 被当脚本编译 getshell](web-java-component-tomcat-cve-2024-50379-case-race-rce.md) | verified | high | 2026-11-05 |
| [Tomcat Adapter 内存马：替换 AbstractProcessor.adapter 的 CoyoteAdapter](web-java-component-tomcat-adapter-memshell.md) | verified | high | 2026-11-05 |
| [Tomcat AJP（CVE-2020-1938）：javax.servlet.include.* 属性注入让 JspServlet 把任意文件编译执行](web-java-component-tomcat-cve-2020-1938-ajp-include-attribute-jsp-rce.md) | verified | high | 2026-12-14 |
| [Tomcat autoDeploy 上下文描述符植入：三文件写入（投毒 WEB-INF/web.xml 的 jsp-file + WEB-INF/x.env 的 jspInit + conf/Catalina/localhost/z.xml 的 Context docBase）→ autoDeploy 扫描部署新上下文 → 部署期 jspInit 执行，无触发请求](web-java-component-tomcat-autodeploy-context-descriptor-webxml-jspinit-implant.md) | draft | medium | 2026-12-25 |
| [Tomcat ConnectionHandler.proto 内存马：反射替换 Http11NioProtocol 为恶意子类，重写 getClientCertProvider 在 Processor 处理前执行命令](web-java-component-tomcat-connectionhandler-proto-getclientcertprovider-memshell.md) | verified | medium | 2026-11-13 |
| [Tomcat CoyoteAdapter URL 解析差异：parsePathParameters 丢弃 ;参数 + normalize 归一化 ../，绕过后缀白名单与 getRequestURI 鉴权](web-java-component-tomcat-coyoteadapter-semicolon-normalize-parser-differential.md) | verified | high | 2026-11-16 |
| [Tomcat CVE-2017-12615 Windows 变体：PUT `/shell.jsp%20` 尾随空格绕过 JspServlet 的 *.jsp 映射，DefaultServlet 落盘 shell.jsp 写 WebShell](web-java-component-tomcat-cve-2017-12615-windows-trailing-space-put-jsp.md) | verified | high | 2026-12-15 |
| [Tomcat CVE-2017-12615：PUT 方法 + `/1.jsp/` 后缀绕过写入 JSP WebShell](web-java-component-tomcat-cve-2017-12615-put-jsp-upload.md) | verified | high | 2026-11-05 |
| [Tomcat CVE-2017-12616：VirtualDirContext 资源路径尾部加点的 `0.jsp.` 不匹配 *.jsp 映射，DefaultServlet 静态读取时 Windows File API 忽略尾随点，泄露被映射目录中的 JSP 源码](web-java-component-tomcat-cve-2017-12616-virtualdircontext-trailing-dot-jsp-source-disclosure.md) | verified | high | 2026-12-22 |
| [Tomcat CVE-2018-1305：@ServletSecurity 注解安全约束到 Servlet 加载时才注册，先访问受限前缀下由其他 Servlet 处理的子路径即可绕过（EmptyRoleSemantic.DENY 失效）](web-java-component-tomcat-cve-2018-1305-servletsecurity-annotation-load-order-constraint-bypass.md) | verified | high | 2026-12-21 |
| [Tomcat CVE-2019-0221：SSI printenv 指令 getVariableValue 未传 encoding 不做 HTML 转义，printenv 输出所有 SSI 变量（含 QUERY_STRING_UNESCAPED 等请求输入）原样回显导致 XSS（需启用 SSI 且存在用 printenv 的 .shtml；echo 已正确转义）](web-java-component-tomcat-cve-2019-0221-ssi-printenv-xss.md) | verified | high | 2026-12-15 |
| [Tomcat CVE-2019-0232：Windows 下 CGIServlet 开启 enableCmdLineArguments 后 URL 参数经 cmd.exe 注入执行命令](web-java-component-tomcat-cve-2019-0232-cgiservlet-cmdline-windows-rce.md) | verified | high | 2026-11-17 |
| [Tomcat CVE-2020-9484：JSESSIONID 带 ../ 指向可控 .session 文件，FileStore.load 直接反序列化（URLDNS 验证）](web-java-component-tomcat-cve-2020-9484-jsessionid-traversal-filestore-deserialization.md) | verified | high | 2026-12-09 |
| [Tomcat CVE-2023-41080：ROOT 应用 FORM 认证把 //host 存入 savedRequestURL，登录后 303 Location 协议相对 URL 开放重定向](web-java-component-tomcat-cve-2023-41080-formauth-open-redirect.md) | verified | high | 2026-11-10 |
| [Tomcat CVE-2024-50379/56337 大小写竞态的无损检测：PUT 随机文件确认可写、':' 文件名响应码分辨 Windows/Linux、404 页版本区间匹配](web-java-component-tomcat-cve-2024-50379-56337-nondestructive-detection.md) | verified | high | 2026-12-12 |
| [Tomcat CVE-2025-24813 部分 PUT 临时文件名碰撞读取敏感上传文件](web-java-component-tomcat-cve-2025-24813-partial-put-tempfile-collision-disclosure.md) | draft | high | 2026-11-08 |
| [Tomcat CVE-2025-24813：部分 PUT 写入 .session 临时文件 + JSESSIONID 触发 PersistentManager 反序列化 RCE](web-java-component-tomcat-cve-2025-24813-partial-put-session-deserialization-rce.md) | verified | high | 2026-11-07 |
| [Tomcat Digester XML 注入绕过 WAF：XML 编码/实体/CDATA 混淆与 ${a:-c}om 属性占位符拆分 className](web-java-component-tomcat-digester-xml-placeholder-encoding-waf-bypass.md) | verified | medium | 2026-11-10 |
| [Tomcat Digester 运行时 JSP webshell：自定义规则 + base64 XML 触发 setter JNDI](web-java-component-tomcat-digester-jsp-runtime-webshell.md) | verified | high | 2026-11-05 |
| [Tomcat Executor 内存马稳定回显：从 Poller 的 NioSocketWrapper 读取当次请求并 unRead 回填](web-java-component-tomcat-executor-memshell-poller-socketwrapper-unread.md) | verified | high | 2026-11-15 |
| [Tomcat Executor 内存马：替换 NioEndpoint 线程池解析原始请求](web-java-component-tomcat-executor-memshell.md) | verified | high | 2026-11-05 |
| [Tomcat Filter 内存马劫持前端 JS：302 重定向到攻击者脚本，窃取登录明文密码与二因素 token](web-java-component-tomcat-filter-memshell-js-hijack-credential-theft.md) | verified | medium | 2026-11-07 |
| [Tomcat Filter 内存马承载 reGeorg 式 SOCKS5 代理：X-CMD/X-TARGET/X-PORT 头指令 + 会话绑定 SocketChannel，不出网 RCE 后完成内网穿透](web-java-component-tomcat-filter-memshell-socks5-proxy.md) | verified | medium | 2026-11-22 |
| [Tomcat Handler 内存马：替换 NioEndpoint.handler，在 HTTP 解析前 read/unRead 窥探原始请求并 finishResponse 回显](web-java-component-tomcat-handler-memshell.md) | verified | high | 2026-11-10 |
| [Tomcat host-manager 弱口令后添加虚拟主机并把 App base 填成 UNC 路径：Windows 下 Tomcat 主动连攻击者 SMB 共享并自动部署其中的 WAR 得 webshell](web-java-component-tomcat-host-manager-unc-appbase-smb-war-autodeploy.md) | verified | high | 2026-12-17 |
| [Tomcat InvokerServlet 类名路由：/servlet/<全限定类名> 直接调用未映射 Servlet（Tomcat ≤6）](web-java-component-tomcat-invoker-servlet-class-name-routing.md) | verified | high | 2026-11-09 |
| [Tomcat JMX 调用 AccessLogValve.rotate 日志转存写 WebShell：请求行注入 JSP 进 access log，rotate(newFileName) 把当前日志改名为 webapps 下 .jsp](web-java-component-tomcat-jmx-accesslogvalve-rotate-webshell.md) | verified | high | 2026-12-20 |
| [Tomcat JSP 型内存马：JspServletWrapper 子类覆写 service + JspRuntimeContext.addWrapper 绑定 URI，无文件落地且可伪造 404](web-java-component-tomcat-jsp-wrapper-runtime-context-memshell.md) | verified | medium | 2026-11-16 |
| [Tomcat JSP 金蝉脱壳内存马：反射关闭 JspServlet development 或调大 modificationTestInterval，删除 JSP/class 文件后仍驻留](web-java-component-tomcat-jsp-development-flag-memshell-selfdelete.md) | verified | high | 2026-11-16 |
| [Tomcat Listener 内存马：StandardContext.addApplicationEventListener 注入请求监听器](web-java-component-tomcat-listener-memshell.md) | verified | high | 2026-11-05 |
| [Tomcat Manager 弱口令（HTTP Basic base64 变形）+ WAR 部署 getshell](web-java-component-tomcat-manager-basic-weak-auth-war-deploy.md) | verified | high | 2026-11-08 |
| [Tomcat multipart 未完成请求保持临时文件 fd 打开](web-java-component-tomcat-multipart-tempfile-fd.md) | verified | medium | 2026-11-04 |
| [Tomcat Poller 内存马：重写 processKey 在业务前后读取原始 buffer 流量，经 WebSocket 实时外送实现全流量监控](web-java-component-tomcat-poller-memshell-traffic-monitor.md) | verified | medium | 2026-11-15 |
| [Tomcat RFC2231 文件名高位截断：filename*=UTF-8''sh.陪sp 绕过扩展名黑名单落盘 JSP](web-java-component-tomcat-rfc2231-filename-char-truncation-jsp-upload.md) | verified | high | 2026-11-05 |
| [Tomcat server.xml 中 appBase 为空导致 Web 根目录回退到 CATALINA_HOME](web-java-component-tomcat-appbase-empty-webroot-mapping.md) | verified | high | 2026-11-07 |
| [Tomcat Servlet 内存马：反射 StandardContext 创建 Wrapper 并注册 ServletMapping](web-java-component-tomcat-standardcontext-servlet-memshell.md) | verified | high | 2026-11-05 |
| [Tomcat Tribes EncryptInterceptor 解密失败仍转发导致未授权反序列化 RCE（CVE-2026-34486）](web-java-component-tomcat-tribes-encryptinterceptor-deserialization-rce.md) | verified | high | 2026-11-05 |
| [Tomcat Upgrade 内存马：向 httpUpgradeProtocols 注册恶意 UpgradeProtocol](web-java-component-tomcat-upgrade-memshell.md) | verified | high | 2026-11-05 |
| [Tomcat Valve 内存马：StandardContext Pipeline 注入恶意 Valve](web-java-component-tomcat-valve-memshell.md) | verified | high | 2026-11-05 |
| [Tomcat WAR 文件名 # 映射多级上下文（foo#bar.war → /foo/bar/）：manager#app.war 把 WebShell 部署进 Nginx 仅代理的 /manager/* 路径](web-java-component-tomcat-war-hash-context-mapping-proxy-bypass.md) | verified | high | 2026-11-08 |
| [Tomcat WAR 部署期自动执行：web.xml 注册 ServletContextListener 的 contextInitialized 直接 Runtime.exec，绕过只放行 /manager/* 的反代与删 JSP 的 WAF](web-java-component-tomcat-war-listener-contextinitialized-deploy-rce.md) | draft | medium | 2026-11-08 |
| [Tomcat XML 配置经 Digester 自动调用 setter 触发 JNDI 注入](web-java-component-tomcat-xml-digester-setter-jndi.md) | verified | high | 2026-11-05 |
| [Tomcat 上传覆盖 WEB-INF/web.xml：jsp-file 将上传的 .xml 映射为 JSP 并 getshell](web-java-component-tomcat-webxml-overwrite-jsp-file-webshell.md) | verified | high | 2026-11-08 |
| [Tomcat 上传路径穿越覆盖 conf/web.xml：把 *.xml 映射到 JspServlet，上传含 JSP 代码的 .xml 直接 getshell](web-java-component-tomcat-webxml-jsp-servlet-xml-pattern-webshell.md) | verified | high | 2026-11-08 |
| [Tomcat 分号路径参数绕过对 conf 与 .log 的访问拦截](web-java-component-tomcat-semicolon-path-param-access-bypass.md) | verified | high | 2026-11-07 |
| [Tomcat 动态注册 Filter 内存马：StandardContext.addFilterDef/addFilterMapBefore/filterStart](web-java-component-tomcat-dynamic-filter-memshell.md) | verified | high | 2026-11-17 |
| [Tomcat 半通用回显：翻转 ApplicationDispatcher.WRAP_SAME_OBJECT，从 lastServicedResponse ThreadLocal 取 ResponseFacade 写回命令输出](web-java-component-tomcat-lastservicedresponse-wrap-same-object-echo.md) | verified | high | 2026-12-14 |
| [Tomcat 未授权 JMX 读取 Users MBean 明文口令：jconsole 直读 MemoryUser 的 password 属性拿 manager 账号密码，并从 VM 概要读 catalina.home](web-java-component-tomcat-jmx-unauth-users-mbean-password.md) | verified | medium | 2026-12-20 |
| [Tomcat 访问日志泄露 GET 请求中的 token 并重放登录后台](web-java-component-tomcat-accesslog-token-leak-backend-login.md) | verified | high | 2026-11-07 |
| [不出网 Tomcat 内存马 500 失败时用命令执行定位 webroot 后 echo 逐行写 JSP 落地 Webshell，再上传 suo5 搭 HTTP 代理隧道](web-java-component-tomcat-nooutbound-echo-jsp-webshell-memshell-fallback-suo5.md) | verified | high | 2026-11-08 |
| [任意文件读取下载 Tomcat access_log：从 GET 登录请求批量收割明文账号口令接管平台](web-java-component-tomcat-accesslog-get-plaintext-password-harvest.md) | verified | high | 2026-12-10 |
| [冰蝎协议适配 Tomcat Filter 内存马：反编译改造 payload，用 fuck(ServletRequest,ServletResponse) 显式入口替代 equals(PageContext)](web-java-component-tomcat-behinder-filter-memshell-protocol-adapter.md) | verified | high | 2026-11-22 |
| [哥斯拉 FilterShell：Tomcat 动态 Filter 内存马（Cookie 触发 + noLog）](web-java-component-tomcat-godzilla-filtershell-memshell.md) | verified | high | 2026-11-05 |
| [经 AJP 8009 直接发送 multipart 请求体上传文件，再用 javax.servlet.include.path_info 让 JspServlet 编译执行](web-java-component-tomcat-ajp-multipart-body-upload-include-rce.md) | verified | medium | 2026-11-22 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
