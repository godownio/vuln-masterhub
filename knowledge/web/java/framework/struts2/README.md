# Struts2

## 这层是什么

Struts2 OGNL 与历史漏洞。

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
| [OGNL 赋值走哪条 Accessor 决定沙箱开关能否翻转：#context[...] 经 XWorkMapPropertyAccessor 原样 map.put（数组不解包），#_memberAccess 属性经 ObjectAccessor 反射 setter 会把数组参数拆成单元素](web-java-framework-struts2-ognl-assignment-map-vs-object-accessor.md) | verified | medium | 2026-12-22 |
| [S2-009 参数名 z[(foo)('meh')] 为何用 z 前缀：参数表合并成 TreeMap 按 key 自然序处理，z 排在可见字符最末，保证二次求值在被引用参数写入之后](web-java-framework-struts2-param-name-ognl-treemap-order-z-prefix.md) | verified | high | 2026-12-22 |
| [Struts 2.5.16 OGNL 沙箱绕过（CVE-2018-11776 武器化）：#context 被删后改用 #attr['struts.valueStack'].context 取回上下文，不可变黑名单改用 setExcludedClasses('')/setExcludedPackageNames('') 置空，并因 _memberAccess 每请求新建而分两个请求先清全局 OgnlUtil 再 setMemberAccess(DEFAULT_MEMBER_ACCESS) 执行命令](web-java-framework-struts2-2-5-16-ognl-sandbox-attr-valuestack-context-two-request-bypass.md) | verified | high | 2026-12-19 |
| [Struts2 2.0.11.2 旧版本匹配 S2-016/S2-015：redirect/redirectAction 前缀 OGNL 未授权 RCE](web-java-framework-struts2-s2-016-legacy-version-ognl-rce.md) | verified | medium | 2026-11-05 |
| [Struts2 2.3.14.2+ OGNL 沙箱绕过：反射 getDeclaredField/setAccessible 改写 final 的 SecurityMemberAccess.allowStaticMethodAccess](web-java-framework-struts2-allowstaticmethodaccess-final-reflection-bypass.md) | verified | high | 2026-12-15 |
| [Struts2 Action 内存马：运行时配置 namespaceActionConfigs 注入恶意 ActionConfig 与 WebApp 类加载器定义恶意 Action 类](web-java-framework-struts2-actionconfig-memshell.md) | verified | high | 2026-11-14 |
| [Struts2 ActionProxy 取值流入 OGNL 执行：getMethod/getNamespace/getActionName 注入链](web-java-framework-struts2-actionproxy-ognl-injection.md) | verified | medium | 2026-11-05 |
| [Struts2 devMode 调试参数 debug=command&expression= 的 OGNL 求值 RCE（S2-019/CVE-2013-4316、S2-008/CVE-2012-0391 的 devMode 分支）](web-java-framework-struts2-s2-019-s2-008-devmode-debug-command-ognl-rce.md) | verified | high | 2026-12-17 |
| [Struts2 OGNL 沙箱黑名单（struts.excludedClasses）与绕过：2.3.20–2.3.29 覆写 _memberAccess 为 DefaultMemberAccess，2.3.30+/2.5.2+ 用 OgnlUtil 单例 clear 清空 Set](web-java-framework-struts2-ognl-sandbox-excluded-classes-bypass.md) | verified | high | 2026-12-15 |
| [Struts2 REST 插件 S2-033/S2-037 动态方法调用 OGNL 注入：RestActionMapper 把 URL 路径方法段写入 ActionMapping.method，随后 getValue(methodName+"()") 求值 RCE](web-java-framework-struts2-s2-033-s2-037-rest-dmi-ognl-rce.md) | verified | medium | 2026-12-15 |
| [Struts2 S2-001 表单回填二次 OGNL 解析：%{...} 提交值在 UIBean 渲染时被再次求值导致 RCE](web-java-framework-struts2-s2-001-form-repopulate-ognl-rce.md) | verified | high | 2026-11-08 |
| [Struts2 S2-002：s:url/s:a 标签 includeParams=all 将 URL 解码后的请求参数名拼入链接导致反射 XSS](web-java-framework-struts2-s2-002-includeparams-xss.md) | verified | high | 2026-11-22 |
| [Struts2 S2-003：HTTP 参数名被当作 OGNL 表达式求值，\u0023/\u003d 编码绕过 ParameterInterceptor 黑名单执行命令](web-java-framework-struts2-s2-003-unicode-hash-param-name-ognl-rce.md) | verified | high | 2026-11-22 |
| [Struts2 S2-004：FilterDispatcher 静态资源 findStaticResource 二次 URL 解码 + 无过滤导致目录穿越任意文件读取](web-java-framework-struts2-s2-004-filterdispatcher-static-resource-double-decode-traversal.md) | verified | high | 2026-11-22 |
| [Struts2 S2-005：参数名 OGNL 改写 _memberAccess 的 allowStaticMethodAccess/excludeProperties，绕过 S2-003 补丁静态方法限制执行命令](web-java-framework-struts2-s2-005-memberaccess-allowstatic-bypass.md) | verified | high | 2026-11-22 |
| [Struts2 S2-007：类型转换失败时 ConversionErrorInterceptor.getOverrideExpr 把用户值包进单引号存入 overrides，UI 标签回填时 OGNL 求值 RCE](web-java-framework-struts2-s2-007-conversion-error-override-ognl-rce.md) | verified | high | 2026-11-22 |
| [Struts2 S2-009（CVE-2011-3923）：参数名注入 OGNL，用 `z[(name)('meh')]` 二次取参数值绕过 S2-005 对 # 与反斜线的封堵](web-java-framework-struts2-s2-009-param-name-ognl-bypass-rce.md) | verified | high | 2026-12-17 |
| [Struts2 S2-012（CVE-2013-1965）：redirect 结果里 `${param}` 变量在重定向时被 OGNL 二次求值，`name` 参数注入命令执行](web-java-framework-struts2-s2-012-redirect-result-param-ognl-rce.md) | verified | high | 2026-12-17 |
| [Struts2 S2-013：s:url/s:a 标签 includeParams 把请求参数值经 UrlHelper.translateAndEncode 送进 TextParseUtil.translateVariables 做 OGNL 求值 RCE](web-java-framework-struts2-s2-013-includeparams-ognl-rce.md) | verified | high | 2026-12-15 |
| [Struts2 S2-014：S2-013 补丁只限制 %{(#exp)} 形式 OGNL，%{exp} 形式仍经 includeParams 触发；最终修复把 UrlHelper 的 translateAndEncode/translateAndDecode 换成纯 encode/decode](web-java-framework-struts2-s2-014-includeparams-ognl-fix-bypass.md) | verified | medium | 2026-12-20 |
| [Struts2 S2-015：通配符 action `*` + result `/{1}.jsp` 把 action 名带入 StrutsResultSupport.conditionalParse 二次 OGNL 求值 RCE](web-java-framework-struts2-s2-015-wildcard-result-ognl-rce.md) | verified | high | 2026-12-15 |
| [Struts2 S2-016/S2-045 OGNL 漏洞绕 WAF：$ 与 % 互换、双写大括号、+ 拼接 OGNL 关键词](web-java-framework-struts2-ognl-waf-bypass-dollar-brace-plus-concat.md) | verified | high | 2026-11-16 |
| [Struts2 S2-032（CVE-2016-3081）：开启动态方法调用时 `?method:<OGNL>` 前缀把 method 值送进 OGNL 求值 RCE](web-java-framework-struts2-s2-032-dmi-method-prefix-ognl-rce.md) | verified | high | 2026-12-17 |
| [Struts2 S2-045（CVE-2017-5638）Content-Type 头 OGNL 注入 RCE：错误 multipart Content-Type 进异常回灌，经 OgnlUtil 单例清黑名单 + ProcessBuilder 执行回显](web-java-framework-struts2-s2-045-content-type-ognl-rce.md) | verified | medium | 2026-12-22 |
| [Struts2 S2-046（CVE-2017-5638）：multipart 上传 filename 触发解析异常并被当作 OGNL 求值 RCE](web-java-framework-struts2-s2-046-multipart-filename-ognl-rce.md) | verified | medium | 2026-11-16 |
| [Struts2 S2-048（CVE-2017-9791）：Struts1 插件把用户输入经 ActionMessage 拼进 `%{...}` OGNL 求值 RCE（Struts1 Integration 新增 Gangster 表单）](web-java-framework-struts2-s2-048-struts1-plugin-actionmessage-ognl-rce.md) | verified | high | 2026-12-17 |
| [Struts2 S2-052（CVE-2017-9805）：REST 插件按 Content-Type=application/xml 走 XStream 反序列化，XML 标签指定类名 + ImageIO gadget 执行命令](web-java-framework-struts2-s2-052-rest-xstream-xml-rce.md) | verified | high | 2026-12-17 |
| [Struts2 S2-053（CVE-2017-12611）：Freemarker 模板把用户输入解析一次后变表达式、再被 OGNL 二次求值 RCE（payload 末尾须带换行）](web-java-framework-struts2-s2-053-freemarker-double-ognl-rce.md) | verified | high | 2026-12-17 |
| [Struts2 S2-057（CVE-2018-11776）：alwaysSelectFullNamespace + namespace 缺失/通配符时 URL namespace 被 handleNamespace 拼入 location，经 conditionalParse 求值 OGNL RCE](web-java-framework-struts2-s2-057-namespace-alwaysselectfullnamespace-ognl-rce.md) | verified | high | 2026-11-17 |
| [Struts2 S2-059（CVE-2019-0230）：UI 标签 id 属性二次 OGNL 求值 + OgnlUtil 清空沙箱黑名单执行命令](web-java-framework-struts2-s2-059-uibean-id-double-ognl-rce.md) | verified | high | 2026-11-18 |
| [Struts2 S2-061 二次 OGNL 注入：BeanMap 清空沙箱黑名单 + freemarker Execute 执行命令，chunked/大 POST 绕 WAF](web-java-framework-struts2-s2-061-beanmap-ognl-rce.md) | verified | high | 2026-11-18 |
| [Struts2 S2-062（CVE-2021-31805）UIBean name 二次 OGNL 求值：用户可控 name 属性 + BeanMap 沙箱绕过执行命令](web-java-framework-struts2-s2-062-uibean-name-double-ognl-beanmap-sandbox.md) | verified | high | 2026-11-15 |
| [Struts2 S2-066（CVE-2023-50164）：上传文件名参数覆盖导致路径穿越](web-java-framework-struts2-s2-066-upload-filename-param-override.md) | verified | high | 2026-11-05 |
| [Struts2 S2-067（CVE-2024-53677）：top.uploadFileName OGNL 绕过上传文件名修复](web-java-framework-struts2-s2-067-ognl-upload-filename-bypass.md) | verified | high | 2026-11-05 |
| [Struts2 S2-069 (CVE-2025-68493)：xwork DomHelper.parse XXE 文件读取](web-java-framework-struts2-s2-069-domhelper-xxe.md) | verified | high | 2026-11-05 |
| [Struts2 类型转换失败时 ConversionErrorInterceptor 将原始 String 存入 ValueStack overrides，JSP EL ${id} 经 lookupForOverrides 取值未经 HTML 转义输出导致反射型 XSS（int 强类型属性亦成立）](web-java-framework-struts2-conversion-error-override-jsp-el-xss.md) | verified | high | 2026-12-21 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
