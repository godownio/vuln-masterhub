# 表达式注入

## 这层是什么

SpEL、OGNL、MVEL、EL 等表达式注入。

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

- [SpEL](spel/README.md) —— Spring Expression Language 注入与利用。
- [OGNL](ognl/README.md) —— OGNL 注入与 Struts2 利用。
- [MVEL](mvel/README.md) —— MVEL 表达式注入。

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [Apache Commons Jelly 模板解析注入：jelly:core 危险标签（invoke/invokeStatic/new/set）与标签属性中的 JEXL 表达式都能直接执行 Java 代码](web-java-expression-jelly-core-tag-jexl-injection-rce.md) | verified | high | 2026-11-08 |
| [Apache Commons JXPath 1.3 表达式注入原语：getValue 中 exec(java.lang.Runtime.getRuntime(),'cmd') 调用任意静态方法执行命令（CVE-2022-41852）](web-java-expression-jxpath-static-method-invocation-rce.md) | verified | high | 2026-11-08 |
| [Apache Commons SCXML assign expr 表达式求值 RCE：script 标签被过滤时改用 assign 执行任意 Java 调用](web-java-expression-scxml-assign-expression-rce-script-bypass.md) | verified | high | 2026-11-14 |
| [Bean Validation 错误消息 EL 注入：自定义 ConstraintValidator 把用户属性拼进 constraint violation 模板，${} 被 EL 求值执行](web-java-expression-bean-validation-message-interpolation-el-rce.md) | verified | high | 2026-11-16 |
| [EL 注入过滤绕过：MethodExpression 的 getExpressionString 返回安全表达式，invoke 抛 MethodNotFoundException 后回退执行恶意表达式](web-java-expression-el-filter-expression-mismatch-optionalparam.md) | verified | high | 2026-11-16 |
| [EL 表达式注入回显：反射 BufferedInputStream 的 buf 字段 + String(byte[],charset) 构造器，不引入 Scanner/BufferedReader](web-java-expression-el-injection-bufferedinputstream-buf-echo.md) | verified | high | 2026-11-09 |
| [Flowable class 类型执行监听器 + 反射实例化：给 NoOpServiceTask 的 name Expression 字段注入 ${} 触发表达式求值 RCE](web-java-expression-flowable-class-listener-field-expression-rce.md) | verified | high | 2026-11-09 |
| [Flowable expression/delegateExpression 监听器：implementation 直接作为 JUEL 表达式求值，流程启动即 RCE](web-java-expression-flowable-expression-listener-juel-rce.md) | verified | high | 2026-11-09 |
| [Java ScriptEngine 的 isJson 校验直接 eval 字符串：_json 参数经 BaseResult 构造器直达 Nashorn 代码执行](web-java-expression-scriptengine-isjson-eval.md) | verified | medium | 2026-11-05 |
| [JBoss Seam 2.3.1 EL 黑名单绕过：用 ''['class'] 数组下标取 Class 替代 .getClass()/.class.，getDeclaredMethods()[15]/[7] 索引反射调用 Runtime.exec](web-java-expression-jboss-seam-blacklist-array-index-class-forname-bypass.md) | verified | high | 2026-12-19 |
| [JBoss Seam actionMethod 双重 EL 评估注入：SafeActions 白名单被页面已有 #{request.getParameter(...)} 满足，handleOutcome 经 Interpolator 把返回值再当 EL 求值执行命令](web-java-expression-jboss-seam-actionmethod-safeactions-double-el-evaluation-rce.md) | verified | high | 2026-12-19 |
| [JBoss Seam CVE-2010-1871：actionOutcome 导航参数进入 EL 插值解析，反射串 Runtime.exec 执行命令](web-java-expression-jboss-seam-cve-2010-1871-actionoutcome-el-injection.md) | verified | high | 2026-11-22 |
| [JellyContext.compileScript 直接接收远程 URL：服务端按攻击者给的地址拉取 XML 脚本，getXMLReader().parse 解析后 Script.run 执行 jelly:core 危险标签导致 RCE](web-java-expression-jelly-compilescript-remote-url-script-rce.md) | verified | medium | 2026-11-09 |
| [jetbrick-template 表达式注入：Class::method 反射 + 字符串拼接绕黑名单加载内存马](web-java-expression-jetbrick-template-class-static-injection-rce.md) | verified | high | 2026-11-07 |
| [JEXL new() 任意文件读写：Scanner 读文件、FileOutputStream.write(int) 逐字节写文件](web-java-expression-jexl-file-read-write-scanner-fileoutputstream.md) | verified | high | 2026-11-09 |
| [JEXL new() 实例化 ProcessBuilder 命令执行：数组字面量或 split 构造 String[]](web-java-expression-jexl-new-processbuilder-command-exec.md) | verified | high | 2026-11-09 |
| [JEXL new() 触发反序列化：ObjectInputStream(FileInputStream).readObject() 读取本地 payload](web-java-expression-jexl-objectinputstream-deserialization.md) | verified | high | 2026-11-09 |
| [JEXL new() 调 SnakeYAML.load 组件 gadget：!!JdbcRowSetImpl 属性注入触发 JNDI lookup](web-java-expression-jexl-snakeyaml-load-gadget.md) | verified | high | 2026-11-09 |
| [JEXL 无引号/关键字过滤 bypass：用数字方法链 1.toString().charAt(0).toChars(N) + String.valueOf 构造任意字符串](web-java-expression-jexl-no-quote-string-construction-bypass.md) | verified | high | 2026-11-09 |
| [Jinjava/HubL 模板表达式 EL 注入：'a'.getClass().forName 加载 ScriptEngineManager→Nashorn eval 执行 ProcessBuilder 并回显](web-java-expression-jinjava-hubl-el-scriptenginemanager-nashorn-rce.md) | verified | high | 2026-12-19 |
| [JSP EL 无引号字符串构造绕过：true.toString().charAt(0).toChars(N)[0].toString().concat 拼出类名与命令](web-java-expression-el-no-quote-tochars-string-construction-bypass.md) | verified | high | 2026-11-11 |
| [JSP EL 表达式注入的 WAF 绕过与 Scanner 回显](web-java-expression-el-injection-waf-bypass-scanner-echo.md) | verified | high | 2026-11-05 |
| [JustEL 表达式注入 + 配置路径穿越写 plugins.txt + HotInstallPlugin 热加载：addCart 参数到任意类实例化 RCE](web-java-expression-justel-plugin-hotload-config-path-traversal.md) | verified | high | 2026-11-07 |
| [QLExpress 方法白名单下的属性 get/set 绕过：`obj.prop=...` 触发 setter、读属性触发 getter，打 JdbcRowSetImpl/c3p0/logback JNDI](web-java-expression-qlexpress-property-setter-getter-jndi-gadget.md) | verified | medium | 2026-12-13 |
| [QLExpress 方法白名单绕过：`new` 构造器不受方法级安全策略约束，实例化 IniEnvironment 注入 Shiro INI 完成二次反序列化 RCE](web-java-expression-qlexpress-new-constructor-ini-environment-rce.md) | verified | medium | 2026-12-13 |
| [Spring spring:message 标签属性二次 EL 求值（CVE-2011-2730）：param 回显出的 ${...} 被 Spring 再当 EL 执行一次，反射调用 Runtime 实现 RCE](web-java-expression-spring-message-cve-2011-2730-double-el-evaluation.md) | verified | medium | 2026-12-13 |
| [定时任务 invokeTarget 白名单子串 + 黑名单遗漏：ELProcessor#eval EL 注入 RCE](web-java-expression-invoketarget-whitelist-substring-elprocessor-el-rce.md) | verified | high | 2026-11-07 |
| [用户可控 Groovy 代码/脚本注入：GroovyShell/GroovyScriptEngine/GroovyClassLoader/ScriptEngine/MethodClosure 五类 sink 与命令执行语法](web-java-expression-groovy-script-injection-sink-inventory.md) | verified | high | 2026-11-14 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
