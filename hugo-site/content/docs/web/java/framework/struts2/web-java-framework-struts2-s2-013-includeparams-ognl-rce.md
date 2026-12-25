---
id: web-java-framework-struts2-s2-013-includeparams-ognl-rce
title: Struts2 S2-013：s:url/s:a 标签 includeParams 把请求参数值经 UrlHelper.translateAndEncode 送进 TextParseUtil.translateVariables 做 OGNL 求值 RCE
type: scenario
domain: web
path: web/java/framework/struts2
technique: struts2-s2-013-includeparams-ognl-rce
tags:
- java
- struts2
- ognl
- expression-injection
- rce
- taglib
- includeParams
- s2-013
cve:
- CVE-2013-1966
severity: critical
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1300
  verified_at: '2026-12-15T10:51:01+08:00'
  notes: 已对照原文及12张图核对：includeParams get/all 触发条件、translateAndEncode→translateVariables→OgnlValueStack 堆栈图与 payload 一致；堆栈方法名已修正为 evaluateExtraParams；原文未写 CVE 编号，CVE-2013-1966 为公开对应关系；原文仅给 payload 与调试堆栈未附执行回显截图，未实际复现；原文版本区间为演示环境版本且原文声明与漏洞影响范围不对应，已 clear affected_versions。
url: /docs/web/java/framework/struts2/web-java-framework-struts2-s2-013-includeparams-ognl-rce/
draft: false
kb_aliases:
- S2-013
- CVE-2013-1966
- includeParams OGNL 注入
- s:url includeParams RCE
- s:a includeParams RCE
- UrlHelper translateAndEncode OGNL
- Struts2 标签 includeParams 表达式注入
---

## 一句话结论

Struts2 的 `<s:url>`/`<s:a>` 标签设置 `includeParams="get"` 或 `"all"` 时，会把请求参数合入待生成链接的参数集合，`UrlHelper.buildParametersString → translateAndEncode → TextParseUtil.translateVariables` 在拼 URL 阶段把参数值里的 `${...}` 当 OGNL 表达式在 OgnlValueStack 上求值；攻击者在参数值中放 `${(#_memberAccess["allowStaticMethodAccess"]=true).(@java.lang.Runtime@getRuntime().exec(...))}` 即可先打开静态方法开关再执行命令（S2-013）。

## 原理

- 触发点在标签渲染阶段而非 Action 参数绑定：JSP 渲染 `<s:a>`/`<s:url>` 时，组件 `evaluateParams`（`UIBean` → `Anchor.evaluateExtraParams`）→ `ServletUrlRenderer.renderUrl` → `UrlHelper.buildUrl` → `buildParametersString` → `translateAndEncode` → `translateVariable` → `TextParseUtil.translateVariables`，对每个参数值做 `${...}` 占位符解析，最终落到 `OgnlValueStack.findValue` 按 OGNL 求值。调试堆栈即为 `tryFindValueWhenExpressionIsNotNull → findValue → translateVariables → translateVariable → translateAndEncode → buildParametersString → buildUrl → renderUrl → evaluateExtraParams → evaluateParams`。
- `includeParams` 属性决定请求参数是否进入这条参数集合：`none`（默认）不包含；`get` 只包含 GET 参数；`all` 同时包含 GET 与 POST 参数。只有被纳入的参数值才会经过 `translateVariables`，因此 `none` 不触发，`get` 只能靠 GET 请求触发，`all` 时 GET/POST 均可。
- 被 `translateVariables` 按 OGNL 求值后，表达式里的 `#_memberAccess` 指向 OgnlContext 中的 MemberAccess 对象（源码字段 `private MemberAccess _memberAccess = DEFAULT_MEMBER_ACCESS`），运行时实际是 Struts 的 `SecurityMemberAccess`（继承 `ognl.DefaultMemberAccess`），其 `allowStaticMethodAccess` 字段默认为 false，用于禁止 `@类@静态方法` 形式的调用。
- 2.3.14.1 之前该字段带 `setAllowStaticMethodAccess` 的 setter：OGNL 索引赋值 `#_memberAccess["allowStaticMethodAccess"]=true` 等价于调用 setter 打开开关，之后 `@java.lang.Runtime@getRuntime().exec(...)` 即可执行命令。2.3.14.2 起字段变 final 且 setter 被删，同一赋值失效，需要改用反射改写 final 字段（见关联卡）。
- 成立根源：`translateVariables` 本用于展开标签属性里的 `${...}` 占位符，但被 `includeParams` 引入的"用户可控参数值"也被同一条求值路径处理，等于把文本参数当表达式执行。

## 触发条件

- 目标为受影响 Struts2 版本（原文节标题以 struts2-2.3.14.1 之前为可直接改写 payload 的阶段）；
- 页面 JSP 中存在 `<s:url>` 或 `<s:a>` 标签且 `includeParams` 为 `get` 或 `all`（为 `none` 不触发）；
- 攻击者可控请求参数值进入上述参数集合：`includeParams="get"` 时挂 GET 查询串，`includeParams="all"` 时 GET 或 POST 均可；
- 参数值中的 `${...}` 未被额外过滤，且 OGNL 能访问 `#_memberAccess`。

## 利用步骤

1. 找页面中回显当前请求参数的 `<s:url>`/`<s:a>` 链接（响应 href/URL 中自动带上了请求参数），判断 `includeParams` 是 `get` 还是 `all`。
2. 将 payload 放进某个请求参数的值中（URL 编码后发送；参数名随意）。
3. payload 先用 `#_memberAccess["allowStaticMethodAccess"]=true` 打开静态方法调用，再用 `@java.lang.Runtime@getRuntime().exec(...)` 执行命令。
4. 验证：可让命令写文件/DNS 外带，或用 `@org.apache.commons.io.IOUtils@toString(...getInputStream())` 把输出当字符串回显（该返回值会替换回 URL 参数中）；原文用弹计算器验证。

## PoC

原文 payload（放入任意请求参数值，`includeParams="get"` 用 GET，`"all"` 可用 GET/POST）：

```text
${(#_memberAccess["allowStaticMethodAccess"]=true).(@java.lang.Runtime@getRuntime().exec('open /Applications/Calculator.app'))}
```

调试时 `OgnlValueStack.tryFindValue` 中的表达式为：

```text
#_memberAccess["allowStaticMethodAccess"]=true,#a=@java.lang.Runtime@getRuntime()...
```

即 `${...}` 内的内容被 `translateVariables` 剥出后直接交给 OGNL 求值。

## 变体与关联

- **同名属性不同漏洞**：[[web-java-framework-struts2-s2-002-includeparams-xss]] 是 `includeParams=all` 把 URL 解码后的参数名拼入链接的 HTML 注入（XSS，2.0.0–2.1.8.1）；本卡是参数值被当 OGNL 表达式求值（RCE），两者触发数据、求值路径与危害均不同。
- **沙箱阶段**：2.3.14.2 起 `SecurityMemberAccess.allowStaticMethodAccess` 变 final 且删除 setter，本 payload 的直接赋值失效，需经 `getDeclaredField + setAccessible + set` 反射改写（[[web-java-framework-struts2-allowstaticmethodaccess-final-reflection-bypass]]）；更早版本（2.0.0–2.1.8.1）同类开关绕过见 [[web-java-framework-struts2-s2-005-memberaccess-allowstatic-bypass]]；2.3.20+ excludedClasses 沙箱见 [[web-java-framework-struts2-ognl-sandbox-excluded-classes-bypass]]。
- **同类"标签二次求值"**：S2-001 表单回填、S2-007 类型转换错误回填、S2-059/S2-062 UIBean 属性二次求值等（见 struts2 目录各卡）；S2-015 是 result location 经 `StrutsResultSupport.conditionalParse` 的二次求值（[[web-java-framework-struts2-s2-015-wildcard-result-ognl-rce]]）。
- 变体：`@java.lang.Runtime@getRuntime()` 可换 `@java.lang.ProcessBuilder@`、`java.lang.System` 等静态调用；回显可用 `IOUtils.toString` 或写 response。

## 检测与防御

- 升级到修复版本（原文节标题以 2.3.14.1 为直接改写 payload 的分界，2.3.14.2 起对该字段做 final 加固）；仅靠加 final 仍可被反射绕过，应升到含 excludedClasses 沙箱的版本并修复所有 OGNL 注入入口。
- 标签层：`<s:url>`/`<s:a>` 不使用 `includeParams="get"/"all"`（保持默认 `none`）；如必须回显参数，对参数值做白名单/编码，且不要把不可信字符串重新送入表达式解析。
- 检测：请求参数值中出现 `${`、`%24%7B`、`_memberAccess`、`allowStaticMethodAccess`、`@java.lang.Runtime@`、`@java.lang.ProcessBuilder@`；监控 `TextParseUtil.translateVariables → OgnlValueStack.findValue` 调用栈中参数值来源于请求的 OGNL 求值；Web 进程异常派生子进程。
- 纵深：最小权限运行容器，禁 `Runtime.exec`/`ProcessBuilder` 派生进程，部署 RASP 拦截 OGNL 求值链。
