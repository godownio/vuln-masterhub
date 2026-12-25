# 类加载

## 这层是什么

ClassLoader、字节码、内存马与加载机制。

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
| [Agent 内存马反查杀——注入后删除 /tmp/.java_pid<pid> 阻断后续 Attach API 查杀与再注入](web-java-classloader-agent-memshell-antidetect-java-pid-delete.md) | verified | medium | 2026-11-16 |
| [Agent 内存马复活——ShutdownHook 在 JVM 关闭时从内存还原 agent/inject jar 并重新 Attach 注入](web-java-classloader-agent-memshell-shutdownhook-revive.md) | verified | medium | 2026-11-16 |
| [Agent 改写 java.lang.reflect.Field/Method.setAccessible：关闭 JDK9+ 模块访问检查，解锁依赖私有字段/方法的 JDK17 gadget](web-java-classloader-agent-transform-setaccessible-module-check-bypass.md) | verified | medium | 2026-12-13 |
| [agentmain + javassist 改写 ApplicationFilterChain.doFilter：口令门控命令内存马与 internalDoFilter 还原](web-java-classloader-agentmain-javassist-filterchain-password-cmd-memshell.md) | verified | medium | 2026-11-17 |
| [agentmain 改写 ApplicationFilterChain.doFilter：借 ServletContext 动态注册 API 装入 EvilServlet](web-java-classloader-agentmain-filterchain-dynamic-servletregistration.md) | verified | medium | 2026-11-08 |
| [AgentNoFile 无文件 Java Agent：Windows enqueue/Linux /proc/self/mem 执行 shellcode 调 JNI_GetCreatedJavaVMs 精确取 JVMTIEnv，伪造 JPLISAgent 后 redefineClasses 植内存马](web-java-classloader-agentnofile-jni-getcreatedjavavms-jvmtienv.md) | verified | high | 2026-11-15 |
| [ASM + Instrumentation 热替换：Attach Agent 篡改认证与业务逻辑](web-java-classloader-asm-retransform-auth-bypass.md) | verified | high | 2026-11-05 |
| [BCEL ClassLoader $$BCEL$$ 编码加载任意字节码：Repository/Utility 编码与 loadClass 静态块执行](web-java-classloader-bcel-utility-encode-loadclass-primitive.md) | verified | high | 2026-11-15 |
| [CC 反射链调用 IBM BSF AdapterClassLoader#defineClass：无 TemplatesImpl、不出网时反序列化加载任意字节码](web-java-classloader-deser-cc-adapterclassloader-defineclass-memshell.md) | verified | medium | 2026-12-13 |
| [defineClass 内存加载字节码替代写盘做反序列化回显：CC3.1 Transformer 链取 DefiningClassLoader 公开 defineClass('R', byte[]) → newInstance → exec，异常抛错把命令输出带出来](web-java-classloader-deser-cc31-definingclassloader-defineclass-echo.md) | verified | medium | 2026-12-21 |
| [Groovy @Grab/@GrabResolver 经 Grape 拉取远程恶意 jar：META-INF/services/org.codehaus.groovy.plugins.Runners 列出的类被实例化执行构造器](web-java-classloader-groovy-grab-grape-runners-jar-rce.md) | verified | medium | 2026-11-14 |
| [JAR 上传 + 可控 getter 反射 URLClassLoader.addURL 动态加 classpath：jar:file 绕过协议黑名单，反序列化加载类触发 static 块 RCE](web-java-classloader-urlclassloader-addurl-uploaded-jar-deser-rce.md) | verified | high | 2026-11-08 |
| [Java Agent + ASM 改写 Spring/Shiro 框架 Filter 的工程化内存马](web-java-classloader-agent-asm-framework-filter-memshell.md) | verified | medium | 2026-11-12 |
| [Java Agent Hook 登录过滤器记录明文口令：改造周瑜（ZhouYu）Agent 注入 Bitbucket，命令注入分片上传 8MB JAR](web-java-classloader-javaagent-login-filter-plaintext-capture.md) | verified | high | 2026-11-14 |
| [Java Agent redefineClasses 的 lambda 限制：新字节码含 lambda 即 ClassFormatError 或增删方法报错，宿主类选择与 ASM 清空方法体绕过](web-java-classloader-agent-redefine-lambda-expression-host-class.md) | verified | high | 2026-11-12 |
| [Java Agent 攻防：jvmtiEnv 链顺序与 _cached_class_file 缓存决定 redefine/retransform 的检测可见性与回滚](web-java-classloader-agent-jvmtienv-chain-order-cached-classfile.md) | verified | high | 2026-11-13 |
| [Java Agent 注入 WebSocket 加密 C2 后门：VirtualMachine.attach + loadAgent 在运行中 JVM 内起外连客户端，AES 加密 JSON 命令与结果伪装业务流量](web-java-classloader-agent-websocket-encrypted-c2-backdoor.md) | verified | medium | 2026-12-10 |
| [Java Attach Agent 改写 HttpServlet.service 为通用 Jar Loader：lUrl/lName 从远程加载并实例化任意类](web-java-classloader-agent-httpservlet-jar-loader.md) | verified | high | 2026-11-07 |
| [Java Attach API 加载 JVMTI Agent 改写 HttpServlet.service 实现内存马](web-java-classloader-attach-api-jvmti-agent-memory-shell.md) | verified | high | 2026-11-05 |
| [Java Attach 机制攻击面：手工写 .attach_pid 并 SIGQUIT 触发 Attach Listener，经 /tmp/.java_pid<pid> 发 load instrument 加载 agent JAR 实现 RCE](web-java-classloader-java-attach-agentmain-sigquit-load-instrument-rce.md) | verified | high | 2026-11-18 |
| [Java 关键字黑名单绕过：JARSoundbankReader#getSoundbank 经 SPI 远程加载 JAR 执行代码](web-java-classloader-jarsoundbankreader-spi-remote-jar-rce.md) | verified | high | 2026-12-11 |
| [Java 动态会话密钥 AES 加密一句话木马（冰蝎 v1）：GET 握手换 Session key，POST 密文解密后自定义 ClassLoader.defineClass 加载 class 字节码并 equals(pageContext) 执行，ASM 静态字段注入参数](web-java-classloader-session-key-aes-encrypted-webshell-defineclass.md) | verified | high | 2026-12-20 |
| [JDBC Driver SPI 劫持：投放恶意 JAR 透明截获数据库凭证](web-java-classloader-jdbc-driver-spi-credential-theft.md) | verified | high | 2026-11-05 |
| [JDK 11 脚本环境加载任意类：Unsafe.defineAnonymousClass 清空 Reflection.fieldFilterMap/methodFilterMap 并刷新 Class.reflectionData 后反射 defineClass](web-java-classloader-jdk11-reflection-filter-unsafe-defineclass-bypass.md) | verified | high | 2026-11-13 |
| [JDK 17+ 强封装绕过：Unsafe 篡改调用者 Class.module 伪装为 java.base](web-java-classloader-jdk17-class-module-field-spoof.md) | verified | high | 2026-11-05 |
| [JDK 17+ 模块强封装绕过：Unsafe 内存直读 IMPL_LOOKUP](web-java-classloader-jdk-module-encapsulation-bypass-unsafe-impl-lookup.md) | verified | high | 2026-11-05 |
| [JDK 9+ 反射改写 HotSpotVirtualMachine.ALLOW_ATTACH_SELF 绕过 allowAttachSelf 限制，实现进程内 self-attach](web-java-classloader-jdk9-allowattachself-reflection-self-attach.md) | verified | high | 2026-11-17 |
| [JetLinks 协议包加载 RCE：`/api/protocol/convert` 让 `fileId`/`location` 进入 JarProtocolSupportLoader，实例化攻击者 jar 里的 Provider](web-java-classloader-jetlinks-protocol-jar-upload-remote-load-rce.md) | verified | medium | 2026-11-08 |
| [JRE CharsetProvider SPI 注入：任意文件写入 jre/classes 后由 Accept charset 触发命令执行](web-java-classloader-charsetprovider-spi-accept-rce.md) | verified | medium | 2026-11-05 |
| [JSP 一句话 URLClassLoader 远程类加载后门：Class.forName(name, true, new URLClassLoader(new URL[]{new URL(request.getParameter(u))})) 并 getMethods()[0].invoke(null, parameterMap)，?u=远程 jar](web-java-classloader-urlclassloader-remote-jar-jsp-oneliner.md) | verified | medium | 2026-12-21 |
| [JSP 内置 GZIP+Base64 类 blob：反射 defineClass 内存马 + DNSlog 回显](web-java-classloader-gzip-base64-dnslog-jsp-webshell.md) | verified | high | 2026-11-07 |
| [JSP 经 Unsafe.defineAnonymousClass 执行请求参数中的匿名类字节码](web-java-classloader-unsafe-anonymous-class-jsp-shell.md) | verified | medium | 2026-11-04 |
| [JSP 自定义 ClassLoader 注册内存 Servlet WebShell](web-java-classloader-jsp-memory-servlet-webshell.md) | verified | medium | 2026-11-04 |
| [JSP 运行时释放器：Base64 内嵌 JSP 写入 webroot 的临时落地免杀与自毁](web-java-classloader-jsp-runtime-dropper-write-jsp-av-evasion.md) | verified | high | 2026-11-13 |
| [jvmtiEnv 链末尾自移动 + 无限环终止：让防护 Agent 永远看不到被修改字节码（AgentX.jsp）](web-java-classloader-agent-jvmtienv-tail-move-evade-detection.md) | verified | high | 2026-11-13 |
| [memfd_create 配合 Attach 协议实现无文件 Java Agent 注入](web-java-classloader-memfd-fileless-agent-injection.md) | verified | high | 2026-11-05 |
| [MeterSphere PluginController 未授权 RCE：/plugin/add 上传 jar 经反射 addURL 注入系统类加载器，/plugin/customMethod 用 Class.forName 实例化并调用攻击者类](web-java-classloader-metersphere-plugin-controller-upload-jar-preauth-rce.md) | verified | high | 2026-11-16 |
| [MethodHandles.Lookup.defineClass 同包加载字节码：lookup 调用者决定恶意类包名](web-java-classloader-methodhandles-lookup-defineclass-same-package.md) | verified | medium | 2026-11-08 |
| [ptrace 注入原生 so 篡改 JVMMethod hook JVM 方法：soloader 注入 taycan-sdk，JNI_GetCreatedJavaVMs 取环境，hook internalDoFilter 植 Tomcat 内存马](web-java-classloader-ptrace-soloader-jvmmethod-hook-tomcat-memshell.md) | verified | medium | 2026-11-16 |
| [ServletContainerInitializer SPI 注入：WEB-INF/lib 放置 JAR 自动注册后门 Servlet](web-java-classloader-servletcontainerinitializer-spi-backdoor.md) | verified | high | 2026-11-05 |
| [Tomcat JSR-356 WebSocket Endpoint 内存马：反射注册 WsServerContainer 端点实现持久命令通道](web-java-classloader-websocket-endpoint-memshell.md) | verified | high | 2026-11-05 |
| [Tomcat WEB-INF/lib 同名类覆盖：jar 按文件名排序加载、同名类先加载者胜出，上传字母序靠前的 jar 后改 web.xml 触发重载即可替换类（原文称全版本通用）](web-java-classloader-tomcat-lib-jar-alphabetical-order-override.md) | verified | medium | 2026-12-22 |
| [Tomcat 不重启覆盖项目类：webshell 反射 URLClassLoader.addURL 把远程 jar 注入系统类路径，改 WEB-INF/web.xml 触发重载让同名类被替换（新版需先让原类从项目 lib 消失再还原）](web-java-classloader-tomcat-hot-override-addurl-webxml-reload.md) | verified | medium | 2026-12-22 |
| [WebSphere Filter 内存马配置级注册：addFilterInfo + uriFilterMappingInfos 追加入口并重置 chainCache，由容器 _loadFilter 懒实例化恶意 Filter](web-java-classloader-websphere-filter-memshell-filterinfo-urifiltermappings.md) | verified | medium | 2026-12-13 |
| [WebSphere Traditional Filter 型内存马：反射改 chainCache 与 _filterWrappers 动态注册恶意 Filter（9.x ManagedObject 适配）](web-java-classloader-websphere-filter-memshell-chaincache-filterwrappers.md) | verified | medium | 2026-11-14 |
| [Windows 内存马 Anti-Attach 防检测：JNI inline hook jvm.dll 的 JVM_EnqueueOperation，让 attach 请求直接返回](web-java-classloader-windows-antidetach-hook-jvm-enqueueoperation.md) | verified | high | 2026-11-17 |
| [伪造 JVMTIEnv 覆写 Allocate 函数指针，借 JIT 可执行区写 shellcode，实现纯 Java 跨平台任意 Native 代码执行](web-java-classloader-fake-jvmtienv-allocate-jit-native-rce.md) | verified | medium | 2026-11-17 |
| [借尸还魂：遍历 jvmtiEnv 链复用已有 InstrumentationImpl，无 Attach 无 jar 注入 Agent 内存马（NoAgent.jsp）](web-java-classloader-agent-reuse-existing-instrumentation-jvmti-chain.md) | verified | high | 2026-11-13 |
| [内存马 defineClass 的落点选择：从 ServletContext 取 WebApp 类加载器，避免容器实例化 Filter 时 ClassNotFoundException](web-java-classloader-memshell-webapp-loader-selection.md) | verified | medium | 2026-11-08 |
| [冰蝎式 JSP 字节码 Webshell 的载荷组装：javassist 替换 Encrypt、ASM 向构造器注入参数、随机类名与版本降级](web-java-classloader-behinder-bytecode-payload-assembly.md) | verified | medium | 2026-11-08 |
| [包装 BCEL 类加载器的 JSP webshell：ServiceFinder$ServiceName → Cipher → XmlDataSource → Base64Data → NativeString 链触发哈希，加载 $$BCEL$$ 字节码执行](web-java-classloader-servicefinder-base64data-bcel-wrapper-webshell.md) | verified | medium | 2026-12-09 |
| [反序列化反射 addURL 远程 JAR 植入 JDBC SPI 驱动后门：DriverManager 初始化时 ServiceLoader 实例化 FakeDriver 触发 static 块](web-java-classloader-deser-addurl-remote-jar-jdbc-spi-driver-backdoor.md) | verified | high | 2026-11-15 |
| [反序列化回显遇到 TemplatesImpl 被 JDK security 过滤：借 Rhino DefiningClassLoader#defineClass 加载回显字节码](web-java-classloader-deser-templatesimpl-filter-defineclass-echo.md) | verified | high | 2026-11-20 |
| [反序列化打内存马的类加载原语选型：TemplatesImpl/Groovy 走构造器、BCEL 只走静态块](web-java-classloader-deserialization-memshell-loader-selection.md) | verified | medium | 2026-11-07 |
| [反序列化投递冰蝎内存马：JMG 的 JDK_AbstractTranslet 封装让预生成注入器直接塞入 TemplatesImpl._bytecodes](web-java-classloader-deser-jmg-abstracttranslet-behinder-memshell.md) | verified | medium | 2026-12-10 |
| [反序列化链驱动 Attach API 装载 Agent：改写 ApplicationFilterChain.doFilter 植入 cmd Filter 内存马](web-java-classloader-deser-attach-agent-filterchain-memshell.md) | verified | medium | 2026-11-08 |
| [可控 Class.forName 类名触发类初始化：static 初始化块执行任意代码（含 $ 内部类与 fastjson checkAutoType 关联）](web-java-classloader-forname-initialize-static-block-exec.md) | verified | medium | 2026-11-14 |
| [改依赖 jar 内 Filter 类做持久化马：Javaassist 插入 doFilter + JarFile/JarOutputStream 原地替换，重启后全站生效](web-java-classloader-jar-filter-class-patch-persistent-memshell.md) | verified | high | 2026-11-16 |
| [无 Java 环境下用 Node 直接改 class 常量池字符串：定位 CONSTANT_Utf8 的 2 字节长度并原位替换，参数化 JSP/内存马字节码 payload](web-java-classloader-node-bytecode-constant-pool-string-patch.md) | verified | high | 2026-11-20 |
| [无文件落地 Agent 内存马：远程类加载注入器改 jvmtiEnv 的 can_redefine_classes，用 InstrumentationImpl.redefineClasses 内存替换宿主类](web-java-classloader-fileless-agent-memshell-jvmti-can-redefine-patch.md) | verified | medium | 2026-11-12 |
| [替换 JPLISAgent 的 mInstrumentationImpl/mTransform 为自定义类方法：消除 ClassFileTransformer 与 addTransformer 特征](web-java-classloader-agent-replace-jplisagent-transform-custom-method.md) | verified | high | 2026-11-13 |
| [用 jdk.nashorn.internal.runtime.ScriptLoader#installClass 特殊类加载器加载 Base64 字节码：常规 defineClass 类加载器被禁时的 JSP webshell](web-java-classloader-nashorn-scriptloader-installclass-webshell.md) | verified | high | 2026-12-09 |
| [纯 Java 自建 JPLISAgent：符号定位 JavaVM/main_vm + setHasRetransformableTransformers 造 JvmtiEnv，解析 jobject→InstanceKlass._methods 取 jmethod](web-java-classloader-agent-self-build-jplisagent-java-vm-method-parse.md) | verified | high | 2026-11-13 |
| [线程上下文类加载器决定嵌套 jar URL 类型名能否被加载](web-java-classloader-tccl-nested-jar-type-loading.md) | verified | high | 2026-11-04 |
| [自定义 ClassLoader 缺失 Sealed Package 校验导致包内类型注入](web-java-classloader-sealed-package-type-injection.md) | verified | high | 2026-11-04 |
| [覆盖 charsets.jar 之后怎么让它真正被加载：Accept 头里 multipart 前缀 / LRU 缓存两条 Charset.forName 触发链，以及非 Spring 场景的 fastjson Charset setter 触发](web-java-classloader-charsets-jar-load-trigger-accept-multipart-cache-fastjson.md) | verified | high | 2026-11-08 |
| [覆盖 jre/lib/charsets.jar + Accept charset=GBK：JDK 8 字符集类加载触发命令执行](web-java-classloader-charsets-jar-bootstrap-overwrite-accept-gbk-rce.md) | verified | high | 2026-11-06 |
| [跨 Context/跨 Spring Boot 应用内存马排查：Tomcat 容器树枚举 StandardContext + 目标 ServletContext.getClassLoader 突破 ParallelWebappClassLoader 隔离](web-java-classloader-cross-context-tomcat-container-tree-springboot-isolation.md) | verified | high | 2026-11-13 |
| [跨类加载器注入容器对象：同名 FilterMapping 的 ClassCastException 与容器 ClassLoader 反射实例化](web-java-classloader-container-type-identity-memshell.md) | verified | high | 2026-11-08 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
