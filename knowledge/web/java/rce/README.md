# Java 命令执行与反弹 Shell

## 这层是什么

Java 拿到 RCE 后的命令执行与交互式通道：`Runtime.exec`/`ProcessBuilder`、反射进程创建、Windows/Linux 反弹 Shell 与载荷构造。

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
| [Alibaba JVM-Sandbox RASP 绕过：无 import 场景用全限定名读 /proc/1/cmdline 发现 -javaagent，dump agent.jar 分析后反射调用 AgentLauncher.uninstall 卸载 sandbox 再执行命令](web-java-rce-jvm-sandbox-agent-launcher-uninstall-rasp-bypass.md) | verified | high | 2026-12-13 |
| [ELF __attribute__((constructor))：Linux .so 被 dlopen 时经 .init_array 自动执行](web-java-rce-elf-constructor-load-time-exec.md) | verified | high | 2026-11-08 |
| [Flowable BPMN Shell 任务滥用：后台流程设计器配置 command/arg，部署并启动流程执行 PowerShell 命令](web-java-rce-flowable-shell-task-powershell.md) | verified | high | 2026-11-15 |
| [Flowable ScriptExecutionListener：class 监听器填 script + language=js，流程启动时交给 JSR-223 脚本引擎执行命令](web-java-rce-flowable-script-execution-listener.md) | verified | high | 2026-11-09 |
| [H2 SQL 注入经 LINK_SCHEMA 二次建连：concat 拆分绕过关键字黑名单，INIT=RUNSCRIPT 远程加载 SQL 创建 ALIAS 执行命令](web-java-rce-h2-sqli-link-schema-init-runscript-concat-bypass.md) | verified | high | 2026-12-12 |
| [Java FFM API mmap RWX 内存加载 Shellcode：JVM 进程内无子进程执行机器码](web-java-rce-ffm-mmap-shellcode-inprocess.md) | verified | high | 2026-11-05 |
| [Java FFM API 直调 libc system/fork+execve：绕过 Runtime/ProcessBuilder 的 RASP 命令执行拦截](web-java-rce-ffm-native-system-rasp-bypass.md) | verified | high | 2026-11-05 |
| [Java Runtime.exec 命令行参数注入：空格会触发双引号包裹使开关失效，用 TAB 分隔绕过；注入 WinSCP /command 脚本实现任意文件下载](web-java-rce-tab-bypass-quote-winscp-command-switch-injection.md) | verified | medium | 2026-12-22 |
| [Java Socket 双向流泵反弹 Shell（Windows/Linux 通用）](web-java-rce-socket-revshell-stream-pump.md) | verified | high | 2026-11-05 |
| [Java 命令执行重载语义与单字符串复杂命令：exec(String) 被 StringTokenizer 按空白拆词、ProcessBuilder 单字符串当程序名，base64+brace expansion 或 ProcessImpl.start 兜底](web-java-rce-exec-overload-semantics-base64-brace-complex-command.md) | verified | high | 2026-12-14 |
| [Java 命令队列满触发异常兜底：ArrayBlockingQueue.add 抛错进入无校验 handleError，绕过命令白名单 RCE](web-java-rce-command-queue-full-exception-allowlist-bypass.md) | verified | high | 2026-11-07 |
| [Java 库注入：环境变量名黑名单按前缀拦截，前导点 .java.library.path 绕过并把加载路径指向任意上传目录](web-java-rce-env-name-blacklist-dot-bypass-java-library-path-loadlibrary.md) | verified | high | 2026-12-14 |
| [JDWP 动态代码执行注入反向 Java 内存 Shell：ScriptEngine 交互线程反连回显，绕过 Runtime.exec 命令执行检测](web-java-rce-jdwp-inject-reverse-java-memory-shell-scriptengine.md) | verified | medium | 2026-11-12 |
| [JNI_OnLoad 导出符号：JVM 加载原生库时主动调用，无需任何 Java_ 方法即执行](web-java-rce-jni-onload-export-load-time-exec.md) | verified | high | 2026-11-08 |
| [JSON 反射调度接口 controller/task/data 可控：任意对象实例化 + 任意无参方法调用（ProcessBuilder.start 命令执行）](json-reflection-dispatch-arbitrary-instantiation-invoke.md) | verified | medium | 2026-12-14 |
| [JSP pageEncoding/contentType 指定非 UTF-8 编码绕过静态 webshell 检测](web-java-rce-jsp-pageencoding-static-detection-bypass.md) | verified | medium | 2026-11-05 |
| [JSP scriptlet 特殊闭合逃逸生成 Java 的 try/catch 结构绕过检测](web-java-rce-jsp-scriptlet-special-closure-bypass.md) | verified | high | 2026-11-05 |
| [JSP trimDirectiveWhitespaces 拼接 scriptlet 片段绕过 webshell 检测](web-java-rce-jsp-trim-whitespace-fragment-bypass.md) | verified | high | 2026-11-05 |
| [JSP WebShell 源码级免杀：反射调用 Runtime.exec，字符串反转/凯撒移位隐藏类名与方法名，绕过 D盾/河马的关键字查杀](web-java-rce-jsp-webshell-reflection-string-obfuscation-evasion.md) | verified | medium | 2026-12-12 |
| [JSP 反射 ProcessBuilder 免关键字后门：BASE64Decoder 解码类名/方法名/命令，getDeclaredConstructors()[0].newInstance(List) + getMethod(start).invoke，命令与回显全 Base64](web-java-rce-jsp-reflect-processbuilder-base64-webshell-evasion.md) | verified | medium | 2026-12-21 |
| [JSP 无文件 webshell：运行时用 ToolProvider/JavaCompiler 把请求里的 Java 源码编译成 class，URLClassLoader 加载后执行命令](web-java-rce-jsp-javac-runtime-compile-class-webshell.md) | verified | high | 2026-12-09 |
| [JSP 木马上传只收文本：exe 先 Base64 编码经 JSP 写文件点上传，再在网站目录解码还原二进制](web-java-rce-jsp-shell-base64-binary-upload-decode.md) | verified | medium | 2026-12-16 |
| [JSR-223 脚本引擎型 JSP 一句话木马：ScriptEngineManager eval 请求参数当 JS 执行，反向调用 Java 对象完成任意操作](web-java-rce-jsp-scriptengine-js-eval-one-liner-webshell.md) | verified | high | 2026-11-17 |
| [Linux 下 Java 无回显 RCE：控制源端口经 /proc/net/tcp 定位 inode 与 fd，FileOutputStream 直接写回 socket](web-java-rce-linux-proc-net-tcp-fd-socket-echo.md) | verified | high | 2026-12-14 |
| [Mirth Connect 后台通道脚本 JavaScript 命令执行（Postprocessor 回显 + parameters cmd 马）](mirth-connect-channel-script-rce.md) | verified | high | 2026-11-08 |
| [Nashorn JEP202 ClassFilter 绕过：受过滤脚本内新建 ScriptEngineManager 再 eval](web-java-rce-nashorn-jep202-classfilter-nested-engine-bypass.md) | verified | high | 2026-11-09 |
| [Nashorn ScriptEngine 黑名单绕过：Java.type 直接引用 java.nio.file.Files 读文件](web-java-rce-nashorn-java-type-blacklist-file-read.md) | verified | high | 2026-11-06 |
| [Nashorn 引擎 + Base64 JS + BCEL ClassLoader 的 JSP Webshell 静态免杀](web-java-rce-nashorn-bcel-jsp-webshell-av-bypass.md) | verified | medium | 2026-11-05 |
| [Nashorn 脚本引擎黑名单第二轮绕过：Unicode 行分隔符与注释过滤正则的解析差异](web-java-rce-nashorn-blacklist-round2-unicode-comment-parser-differential.md) | verified | high | 2026-11-18 |
| [NginxWebUI reload/check 直接拼接 nginxExe 执行：非 null 请求参数绕过 handlePath 实现 bash -c 反弹](web-java-rce-nginxwebui-reload-check-nginxexe-rce.md) | verified | high | 2026-11-10 |
| [NginxWebUI runCmd 白名单自校验绕过：可控 nginxExe/nginxPath + handlePath 漏删 $、()、{} 导致命令执行](web-java-rce-nginxwebui-runcmd-allowlist-selfcheck-bypass.md) | verified | high | 2026-11-13 |
| [OA BeanShell Interpreter.eval 代码执行（script_run.jsp / 调度任务 JobDataMap）](web-java-rce-oa-beanshell-interpreter-eval.md) | verified | medium | 2026-11-05 |
| [OpenRASP 栈检查豁免自身包：反序列化实例化 Spring XML 反射置 disableHooks，先卸防再打 CC](web-java-rce-openrasp-springxml-disablehooks-pre-rce.md) | verified | high | 2026-12-13 |
| [OpenSSL s_client + FIFO 加密反弹 Shell：-keylogfile 留痕可还原 TLS 命令](web-java-rce-openssl-s-client-keylogfile-encrypted-revshell.md) | verified | high | 2026-11-07 |
| [Oracle 10g Java 命令执行回显坑：Linux 用 exec(String[]) {/bin/bash,-c,args} 获得 shell 语义，Windows 用 exec(String) 避开 cmd /c 可执行文件子进程流丢失；varchar2 回显上限 4000 字节](web-java-rce-oracle-java-exec-runtime-overload-windows-stream-loss-varchar2-limit.md) | verified | medium | 2026-12-22 |
| [ProcessBuilder 数组命令注入只有程序名可控时升级任意代码执行：程序名设为 "cscript.exe"、参数注入 //E:Jscript，让上传的 .tmp 文件当作 JScript 脚本执行](web-java-rce-processbuilder-array-cmd-injection-cscript-jscript-uploaded-file.md) | verified | high | 2026-12-17 |
| [ProcessBuilder 直连 JSP 命令后门源码级免杀：byte[] 拆串重组 cmd /c 与 /bin/bash -c、Scanner 取回显、File.separatorChar 判 OS，避开 cmd/exec/shell 等敏感变量名](web-java-rce-jsp-processbuilder-bytearray-string-evasion.md) | verified | medium | 2026-12-21 |
| [RASP 命令执行拦截的线程上下文绕过：从 HTTP 线程 fork 新线程执行命令](web-java-rce-rasp-http-thread-context-new-thread-bypass.md) | verified | high | 2026-11-06 |
| [Runtime.exec(String) 分词限制与 bash $@|bash 单字符串反弹 Shell](web-java-rce-runtime-exec-string-tokenizer-bash-revshell.md) | verified | high | 2026-11-05 |
| [Runtime.exec(String) 拼接参数命令注入：无 shell 元字符，但 installPath 前缀可控即可执行任意程序，|| 并非命令分隔符](web-java-rce-runtime-exec-string-prefix-program-command-injection.md) | verified | high | 2026-11-14 |
| [RuoYi 4.6.2–4.7.1 定时任务协议黑名单单引号拆分绕过：r'm'i 经参数引号剥离还原为 rmi，JndiLocatorDelegate.lookup 触发 JNDI RCE](web-java-rce-ruoyi-job-single-quote-protocol-blacklist-bypass-jndi.md) | verified | high | 2026-11-16 |
| [RuoYi 4.7.2 定时任务类名黑名单绕过：ldaps 协议 + JndiDataSourceLookup.getDataSource 触发 JNDI](web-java-rce-ruoyi-472-joberror-ldaps-jndidatasourcelookup.md) | verified | medium | 2026-11-16 |
| [RuoYi 4.7.2 定时任务黑名单绕过：上传可控 Velocity 配置文件，RuntimeInstance.init 的 DataSourceResourceLoader 在初始化时触发 JNDI lookup](web-java-rce-ruoyi-472-velocity-config-datasource-jndi.md) | verified | high | 2026-11-16 |
| [RuoYi 4.7.8 计划任务白名单绕过：GenTableServiceImpl.createTable 的 MyBatis ${} SQL 注入改写 sys_job.invoke_target 后触发 RCE](web-java-rce-ruoyi-478-createtable-sqli-job-invoketarget-bypass.md) | verified | medium | 2026-11-09 |
| [RuoYi 4.8 计划任务白名单正则子串绕过：上传文件名含 com.ruoyi.quartz.task 的库，经 logback RenameUtil.renameByCopying 改 .dylib 后 NativeLibLoader.loadLibrary 加载执行](web-java-rce-ruoyi-48-job-whitelist-substring-renameutil-nativelibloader.md) | verified | high | 2026-12-09 |
| [RuoYi ≤4.7.1 不出网 RCE：setProfile 固定上传目录 + /common/upload 上传 JAR 改名 txt + SnakeYAML file 协议 URLClassLoader 本地加载](web-java-rce-ruoyi-offline-snakeyaml-upload-setprofile-file.md) | verified | medium | 2026-11-16 |
| [RuoYi 定时任务调用目标字符串反射 RCE：JobInvokeUtil 任意类方法调用 + SnakeYAML 链与协议黑名单单引号绕过](web-java-rce-ruoyi-job-invoke-target-reflection-snakeyaml.md) | verified | high | 2026-11-07 |
| [RuoYi 定时任务调用目标字符串改用 javax.naming.InitialContext.lookup 触发 JNDI：LDAP ResourceRef 重定向到 HTTP 远程 class 执行命令](web-java-rce-ruoyi-job-invoke-initialcontext-jndi-ldap-rce.md) | verified | medium | 2026-11-14 |
| [Spring MVC actionNetworkCmd 将 ip/time 拼入 sh -c：分号截断的 ping/iperf 命令注入](web-java-rce-spring-actionnetworkcmd-ip-time-sh-c.md) | verified | high | 2026-11-05 |
| [Spring 控制器把请求里的 ScriptContent 拼进 agscript 参数并交给 python 转发：Aggressor 脚本注入 → 任意文件写入（openf/writeb 覆盖配置 → 二次 JDBC 反序列化）](web-java-rce-connect-controller-agscript-script-content-injection-file-write.md) | verified | medium | 2026-11-09 |
| [SpringBoot 硬编码 AES 加密 data 包 → fastjson 解析 sh.shells 数组 → ProcessBuilder 执行并加密回显 RCE](web-java-rce-aes-data-fastjson-shells-processbuilder.md) | verified | high | 2026-11-13 |
| [Tale 博客后台 template/save 任意文件写入：改控制器源码注入 @GetRoute exec 路由，重启后未授权命令执行](web-java-rce-tale-template-save-source-route-injection.md) | verified | high | 2026-11-14 |
| [Tomcat Native APR Proc.create 执行命令：经 org.apache.tomcat.jni 绕过 Java Process 层 RASP（Tomcat < 10.1.0）](web-java-rce-tomcat-jni-proc-create-native-exec.md) | verified | medium | 2026-11-10 |
| [Unsafe.allocateInstance 绕过 Process 构造器 hook：反射调用 UNIXProcess.forkAndExec 直接创建进程](web-java-rce-unsafe-allocateinstance-unixprocess-forkandexec.md) | verified | high | 2026-11-10 |
| [Windows DllMain 的 DLL_PROCESS_ATTACH：LoadLibrary 加载 dll 时即执行载荷](web-java-rce-windows-dllmain-load-time-exec.md) | verified | high | 2026-11-08 |
| [Windows 下 Java 盲 RCE 回显：反射构造 FileDescriptor 暴力猜 fd，BIO/NIO 直接写回响应 socket](web-java-rce-windows-fd-socket-echo-reflection.md) | verified | medium | 2026-12-13 |
| [Windows 命令执行写 JSP 受特殊字符限制：本地 certutil 编码 Base64、目标 certutil -decode 落地，并处理 cmd 行长截断缺尾](web-java-rce-windows-command-exec-certutil-base64-jsp-write-cmdline-truncation.md) | verified | high | 2026-11-15 |
| [不出网/无回显 RCE 借业务写读接口回显：命令输出写进业务数据再从列表接口取回](web-java-rce-no-egress-business-api-write-read-echo.md) | verified | high | 2026-12-13 |
| [出站仅放行 80 端口时的反弹 Shell：JSP 命令执行反复不回连，改用 80 端口监听 + /dev/tcp 指向 80 才通](web-java-rce-revshell-egress-only-80-port-listener.md) | verified | medium | 2026-12-15 |
| [参数化反射调用接口 + zip-slip 写 class 到 jre/classes + BCEL 加载：GetClassValue 任意方法调用链 RCE](web-java-rce-reflect-invoke-endpoint-zipslip-jre-classes-bcel.md) | verified | high | 2026-12-10 |
| [反射调用 ClassLoader#loadLibrary / ClassLoader$NativeLibrary#load 加载本地 DLL/SO：绕开 Runtime/System 的 RASP、EDR 与查杀 hook，配合写文件能力完成落地执行](web-java-rce-reflect-classloader-nativelibrary-load-dll-bypass-hooks.md) | verified | medium | 2026-11-09 |
| [反射调用 ProcessImpl 构造器直接创建进程执行命令](web-java-rce-processimpl-constructor-reflect-exec.md) | verified | medium | 2026-11-05 |
| [命令执行被 RASP/杀软拦截时改调 BeanShell Interpreter.eval：以 String[] 预热 method_map 消除 String/Reader 重载歧义](web-java-rce-beanshell-eval-method-map-preheat.md) | verified | medium | 2026-11-09 |
| [哥斯拉 JSP 马改模板返回伪 404 页 + 客户端 findStr 换自定义前后缀，抹掉 md5(pass+key) 前后 16 位的标准流量指纹](web-java-rce-godzilla-jsp-404-fake-response-findstr-custom-marker.md) | verified | high | 2026-11-09 |
| [哥斯拉上帝模式生成 JSP 马：globalCode/code 全部 stringToUnicode 转义后再嵌入模板，静态关键字扫描难匹配](web-java-rce-jsp-godzilla-godmode-unicode-escape-static-bypass.md) | verified | medium | 2026-11-09 |
| [哥斯拉二开请求流量伪装：客户端随机 UA/Accept、去掉 Cookie 拼接尾分号、在 POST 请求体（pass 参数前后）追加图片/JS 诱饵参数，弱化固定请求指纹](web-java-rce-godzilla-fork-request-traffic-camouflage-random-header-decoy-params.md) | verified | medium | 2026-12-11 |
| [在线 jar 执行沙箱只禁 exec 但授予 loadLibrary：上传 .so 改名 .jar，外部 jar 以 System.load + native 方法 popen 执行命令](web-java-rce-securitymanager-loadlibrary-so-jar-suffix.md) | verified | high | 2026-12-13 |
| [定时任务 invokeTarget 反射调用 + 白名单尾部截断绕过：上传 .so 后 System.load 加载执行](web-java-rce-job-invoketarget-whitelist-suffix-system-load-so.md) | verified | high | 2026-11-07 |
| [红队魔改哥斯拉 JSP WebShell：JDK OrderClassLoaders 反射 defineClass 免杀加载 + uuencode 字符替换流量混淆 + 伪 zip 响应](web-java-rce-jsp-webshell-orderclassloaders-uuencode-traffic-evasion.md) | verified | high | 2026-11-15 |
| [绕过 Method.invoke 检测：用 ReflectionFactory.newMethodAccessor 的 MethodAccessor.invoke 反射调用 ProcessImpl.start 执行命令](web-java-rce-methodaccessor-invoke-processimpl-reflection-bypass.md) | verified | high | 2026-12-09 |
| [绕过 native RASP：/proc/self/mem 改写 RASP .so 内硬编码 JDK 路径字符串，再写 /tmp/evil.so 用 System.load 执行原生载荷](web-java-rce-native-rasp-proc-self-mem-string-patch-load-so.md) | verified | medium | 2026-11-14 |
| [自定义 JNI native 方法执行命令：声明 native exec + C 侧 popen 导出 Java_ 符号，System.load 后调用绕过 Java 层 RASP](web-java-rce-custom-jni-native-popen-exec.md) | verified | medium | 2026-11-10 |
| [表达式求值接口经 Object.getOwnPropertyNames(this) 见 java 包确认后端是 Java Nashorn，未做 ClassFilter 时 java.lang.Runtime.getRuntime().exec 直接 RCE](web-java-rce-nashorn-js-expr-eval-getownpropertynames-java-runtime-exec.md) | verified | medium | 2026-12-15 |
| [进程内反射关闭百度 OpenRASP：Config.disableHooks / hookWhiteAll+cloudSwitch / HookHandler.enableHook 三路卸防](web-java-rce-openrasp-disablehooks-reflection.md) | verified | high | 2026-12-10 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
