---
id: web-java-component-landray-ekp-dataxml-auth-bypass-query-validator-override
title: 蓝凌 EKP dataxml.jsp 鉴权绕过：design.xml 请求级 query 规则 validator=true 凭 service=sysTagTagsService 覆盖模块默认 roleValidator，匿名触发公式脚本求值
type: scenario
domain: web
path: web/java/component
technique: landray-ekp-design-xml-query-validator-override-unauth-dataxml
tags:
- java
- landray
- ekp
- oa
- auth-bypass
- unauthorized
- design-xml
- filter-chain
- dataxml
- expression-injection
- rce
cve: []
severity: critical
confidence: medium
affected_versions: V16
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1173
  verified_at: '2026-12-13T16:55:39+08:00'
  notes: 已对照原文全文及2图核对：design.xml中dataxml.jsp的query规则validator=true凭service参数覆盖模块default roleValidator，Burp截图200校验通过；原文脚本报ReferenceError Runtime not defined已在卡中如实注明并给出Java.type/BeanShell修正；affected_versions V16与原文标题一致；frontmatter无source字段
url: /docs/web/java/component/web-java-component-landray-ekp-dataxml-auth-bypass-query-validator-override/
draft: false
kb_aliases:
- 蓝凌 EKP dataxml.jsp 未授权
- Landray EKP Auth Bypass
- design.xml query validator 覆盖
- service=sysTagTagsService
- filterInvocationInterceptor 绕过
- 蓝凌 EKP 权限配置绕过
- sysFormulaValidate 匿名
---

## 一句话结论

蓝凌 EKP V16 的部分修复版本给 `/sys/common/dataxml.jsp` 加了登录鉴权（直接访问 302 跳登录），但 `design.xml` 权限配置里 `/sys/common/` 模块的默认 `roleValidator` 会被 `dataxml.jsp*` 请求下的一条 `<query validator="true" queryString="service=sysTagTagsService"/>` 规则覆盖：请求只要带上 `service=sysTagTagsService`（放 body 或 query 均可），`filterInvocationInterceptor → checkAuthentication → loadAuthValidator` 就命中该 query 规则并判定为匿名放行，从而未授权访问 dataxml.jsp；再借 `s_bean=sysFormulaValidate`（公式组件）与 `script` 参数触发公式脚本求值，衔接既有 dataxml.jsp 脚本执行 sink 达成 RCE。

## 原理

- **过滤器总入口**：EKP 的鉴权在 `springSecurityFilterChain` 的 `filterInvocationInterceptor` 中完成。`getAttributes(FilterInvocation)` 先取 `filterInvocation.getRequestUrl()`：对非 `/moduleindex` 路径，`url.indexOf('?')` 截掉 query 后先与 `nonAnonymousPaths`/`anonymousPaths` 匹配；都不命中则 `validateCore.checkAuthentication(new ValidatorRequestContext(request, RequestUtils.recoverOriginUri(requestUrl)))`。
- **模块与校验器解析**：`checkAuthentication → loadAuthValidator` 对 URL 截 query、按 `/` 分段，拼出模块路径（`/sys/common/`），从 `design.xml` 取 `SysCfgModule`，再执行 `module.loadAuthValidator(validatorContext)`：模块级默认校验器由 module 的 `defaultValidator` 决定，路径级规则由 `<request path=...>` 与其下的 `<query queryString=... validator=...>` 覆盖。
- **本漏洞的配置语义**：`/sys/common/` 模块的 `defaultValidator="roleValidator(role=SYSROLE_USER;SYSROLE_SYSADMIN;SYSROLE_SECURITY;SYSROLE_AUDITOR)"` 本应要求登录且具备角色；但同一 design.xml 又为 `dataxml.jsp*` 配置了
  `<request path="dataxml.jsp*"><query validator="true" queryString="service=sysTagTagsService"/></request>`。
  `query` 级规则优先于模块默认：当请求参数中 `service=sysTagTagsService` 成立时，`validator="true"`（恒真、等价免鉴权）覆盖 roleValidator，该请求被当作匿名访问放行。
- **为什么可被攻击者满足**：`queryString` 匹配的是**客户端可任意添加的请求参数**（本例放在 POST body 的 `service=sysTagTagsService` 同样生效），不存在服务端签名/来源限制；这个覆盖项本意可能是给内部服务调用放行，却成了公开的免登录口令。
- **后续 sink**：`dataxml.jsp` 用 `s_bean`（分号分隔的 Spring bean 名）取 `IXMLDataBean` 并调用 `getDataList(request)`；`script` 参数进入公式组件求值。原文用 `s_bean=sysFormulaValidate&script=Runtime.getRuntime().exec("calc")`，其异常日志显示 `SysFormulaSimulateByJS` 经 `javax.script` 求值并抛出 `ScriptException: ReferenceError: "Runtime" is not defined in <eval>`——说明该环境是 JavaScript（Nashorn 类）引擎，文章展示的这条脚本本身未执行成功；实际执行命令需用引擎的 Java 互操作（如 `Java.type("java.lang.Runtime").getRuntime().exec(...)`），或改用既有卡记录的 BeanShell bean 版本载荷。原文截图同时给出了公式求值返回 `success="1" message="校验通过"` 与弹出计算器，说明该入口确实求值了不可信脚本，RCE sink 成立，只是 PoC 文本需要按引擎修正。
- **影响**：未授权访问后台公式执行接口，进而以应用进程权限执行命令；同类 `validator="true"` 的 request/query 覆盖项都可用"补齐参数"的方式绕过。

## 触发条件

- 目标为蓝凌 EKP V16 相关系列版本，`/sys/common/dataxml.jsp` 已加鉴权（未登录直访 302 到登录页）。
- 目标 `design.xml` 中仍保留 `dataxml.jsp*` 的 query 覆盖规则（`validator="true"` + `queryString="service=sysTagTagsService"`）。
- 攻击者能发送带 `service=sysTagTagsService` 的请求（query 或表单 body 均可）。
- dataxml.jsp 的公式脚本组件可用（bean 名与版本匹配），且所用脚本引擎允许执行系统命令（Nashorn 用 `Java.type` 互操作，或 BeanShell 版本按既有卡载荷）。

## 利用步骤

1. 直访探测：`POST /ekp/sys/common/dataxml.jsp`，body 带 `s_bean=...&script=...` 但不带 service 参数，确认 302 到登录页（鉴权存在）。
2. 绕过：同一请求追加 `service=sysTagTagsService`（body 末尾即可），重放；状态变为 200 且响应出现 `<dataList><data success="1" message="校验通过！"/></dataList>`，说明命中了匿名 query 规则。
3. 执行：保持 service 参数，构造 `s_bean=sysFormulaValidate&script=<引擎可用载荷>`；按异常日志判断引擎：出现 `javax.script.ScriptException/ReferenceError` 时用 Nashorn `Java.type(...)` 互操作，若为 BeanShell 则用 `Function/**/(...)` 取 Runtime（见关联卡）。
4. 回显：公式返回值/响应 dataList 或异常信息；无回显时用带外（DNS/HTTP）或写文件确认。
5. 平移到其他路径：读取目标 `WEB-INF/KmssConfig/**/design.xml`，枚举所有 `validator="true"` 的 `<request>`/`<query>`，用相同思路补齐其 `path`/`queryString` 条件，可发现同版本其他未授权面。

## PoC

绕过鉴权并触发公式求值（原文在 Windows 下验证；`Runtime.getRuntime()` 在 javax.script 下会报 ReferenceError，仅作为入口可达性验证，执行命令请按引擎修正）：

```http
POST /ekp/sys/common/dataxml.jsp HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Content-Length: <n>

s_bean=sysFormulaValidate&script=Runtime.getRuntime().exec("calc");&service=sysTagTagsService
```

```http
HTTP/1.1 200
Content-Type: text/xml;charset=UTF-8

<dataList>
    <data success="1" message="校验通过！" />
</dataList>
```

对照：去掉 `&service=sysTagTagsService` 的同请求返回 302 跳转登录，说明放行完全由该参数触发。

## 变体与关联

- 同 jsp 的脚本执行 sink 与正确载荷：[[web-java-component-landray-ekp-dataxml-sbean-beanshell-rce]]（`s_bean=sysFormulaSimulateByJS` + BeanShell `Function/**/(...)` 取 Runtime；本卡负责绕过鉴权，RCE 载荷以其为准）。
- 同一 design.xml 权限模型的另一种失效：[[web-java-component-landray-ekp-fssc-common-portlet-hql-sqli-unauth]]（模块级 `defaultValidator="true"` 默认放行未登记路径）；本卡是**request/query 级 `validator="true"` 覆盖模块默认 roleValidator**，凭客户端参数满足匿名条件。
- 另一条前台化路线：[[web-java-component-landray-ekp-sysuicomponent-replaceextend-directory-copy]]（未鉴权把 `/sys/common` 目录复制到匿名路径后访问 dataxml 副本）。
- 变体：`queryString` 条件可以是任意参数名/值，逐个尝试目标 design.xml 中的 `validator="true"` 项即可复用；若升级后该覆盖被移除，回退到目录复制/其他未授权 Action 组合。

## 检测与防御

- 权限配置：不要在 `<request>`/`<query>` 上用 `validator="true"` 做免鉴权覆盖；内部调用放行应改用服务端签名/回环地址/Servlet 内部转发，而不是可伪造的请求参数；对 design.xml 做上线审计，枚举所有 `validator="true"` 规则。
- 代码层：`dataxml.jsp` 不应把请求参数交给公式/脚本引擎求值；至少对 `s_bean` 做 bean 白名单、禁止 `script` 进入解释器。
- 升级：使用官方修复版本，删除 `service=sysTagTagsService` 匿名覆盖项。
- 检测：未登录请求 `/sys/common/dataxml.jsp` 且带 `service=sysTagTagsService`、`s_bean`/`script` 参数；原本 302 的路径在追加某参数后返回 200/`dataList`；`janino`/`javax.script`/BeanShell 相关异常日志（`ReferenceError`、`ScriptException`）；同一来源对 `WEB-INF/KmssConfig` 下 design.xml 的遍历尝试。
