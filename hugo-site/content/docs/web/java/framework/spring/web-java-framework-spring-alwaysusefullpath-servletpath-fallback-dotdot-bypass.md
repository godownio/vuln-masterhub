---
id: web-java-framework-spring-alwaysusefullpath-servletpath-fallback-dotdot-bypass
title: SpringBoot ≤2.3.0 alwaysUseFullPath=false：getPathWithinServletMapping 回退 servletPath，%2e%2e 归一化后命中受保护路由绕过 contains 白名单
type: scenario
domain: web
path: web/java/framework/spring
technique: spring-alwaysusefullpath-false-servletpath-fallback-dotdot-bypass
tags:
- java
- spring
- spring-mvc
- auth-bypass
- path-traversal
- url-encoding
- alwaysusefullpath
- interceptor
- ctf
cve: []
severity: high
confidence: medium
affected_versions: Spring Boot <= 2.3.0.RELEASE（原文标注 alwaysUseFullPath 默认 false；> 2.3.1.RELEASE 默认 true）（原文标记）
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1103
  verified_at: '2026-12-13T02:15:37+08:00'
  notes: 已对照原文全文与11张图片核对：alwaysUseFullPath=false分支调用getPathWithinServletMapping、servletPath经容器解码归一化后使getRemainingPath失配并回退return servletPath的机制与原文源码走读一致；%2e%2e构造在原文仅列于拦截器示例(<2.3.1/spring-web5.2.6)未附独立截图，卡中已注明；已把正文版本边界按原文修正为>2.3.1.RELEASE默认true(Boot2.6前为AntPathMatcher分支)，affected_versions已按原文标记设置；未复跑PoC
url: /docs/web/java/framework/spring/web-java-framework-spring-alwaysusefullpath-servletpath-fallback-dotdot-bypass/
draft: false
kb_aliases:
- alwaysUseFullPath 绕过
- servletPath 回退
- '%2e%2e Spring 绕过'
- swagger-ui 白名单绕过
- getPathWithinServletMapping 回退
- SpringBoot 2.3.0 路径绕过
---

## 一句话结论

当自定义拦截器/Filter 用 `request.getRequestURI()` 的 `contains("swagger-ui")` 之类原始字符串做白名单、而目标运行在 Spring Boot ≤2.3.0（`UrlPathHelper.alwaysUseFullPath=false`、AntPathMatcher 分支）时，可请求 `/api/swagger-ui/%2e%2e/flag`：拦截器看到含 `swagger-ui` 的原始 URI 放行，Spring 在 `getPathWithinServletMapping` 里因解码后的 `pathWithinApp` 与 servletPath 不匹配而回退返回**已由容器解码并归一化的 servletPath**（`/api/flag`），最终路由到受保护 Controller，形成鉴权绕过。

## 原理

- **lookupPath 的两条分支**：`AbstractHandlerMethodMapping.getHandlerInternal` 调 `initLookupPath(request)`；未启用 PathPattern（`usesPathPatterns()==false`，原文：Spring Boot 2.6 之前默认 AntPathMatcher；本卡版本 ≤2.3.0 属于该分支）时进入 `UrlPathHelper.resolveAndCacheLookupPath` → `getLookupPathForRequest`：
  - `alwaysUseFullPath=true`（Boot >2.3.1 默认）：直接返回 `getPathWithinApplication(request)`——对原始 RequestURI 做去分号、URL 解码、折叠 `//`，但**不解析 `..`**；
  - `alwaysUseFullPath=false`（Boot ≤2.3.0 默认）：先算 `pathWithinApp`，再交给 `getPathWithinServletMapping(request, pathWithinApp)`。
- **servletPath 回退为何发生**：`getPathWithinServletMapping` 先取 `servletPath = request.getServletPath()`（Servlet 容器返回的路径已经过解码与 `..` 归一化），再用 `getRemainingPath(pathWithinApp, servletPath)` 求剩余部分。请求 `/api/swagger-ui/%2e%2e/flag` 时：
  - `pathWithinApp`（Spring 自己处理）= `/api/swagger-ui/../flag`（`%2e` 被解码成 `.`，但 `..` 段未被解析）；
  - `servletPath`（Tomcat 处理）= `/api/flag`（`%2e%2e` 解码并归一化掉 `swagger-ui/..`）；
  - 字符串比较在 `/api/` 后即失配，`getRemainingPath` 返回 null；DispatcherServlet 映射在 `/` 时 `request.getPathInfo()` 也为 null、`urlDecode` 默认为 true 跳过再解码分支——最终**回退 `return servletPath`**，lookupPath 变成归一化后的 `/api/flag`。
- **拦截器为什么失效**：鉴权代码用原始 `getRequestURI()`（保留 `%2e%2e` 与白名单片段）做 `contains`/`startsWith` 判断，看到的是 `/api/swagger-ui/%2e%2e/flag`，误认为访问的是公开的 swagger-ui；而路由实际用归一化后的 `/api/flag` 匹配 Controller。
- **版本边界（与直觉相反）**：Boot ≤2.3.0 的 `false` 分支反而因为 servletPath 回退把 `..` 归一化掉，使该构造可用；Boot >2.3.1 改为 `true` 后 lookupPath 保留 `..`（`/api/swagger-ui/../flag`），无法匹配任何 Controller，该 payload 失效——此时要换用分号、编码、后缀、尾斜杠等其它差异（见关联卡）。
- **其它前提**：DispatcherServlet 映射为 `/`（`pathInfo` 为 null）；`UrlPathHelper.urlDecode` 未被关闭；未被 Spring Security `StrictHttpFirewall`（默认拦截 `%2e`、`;`、`//` 等）等统一防火墙拦截。

## 触发条件

- 鉴权使用 Filter/HandlerInterceptor/AOP 且基于原始 `getRequestURI()` 的字符串 `contains`/`startsWith`/`endsWith` 判断。
- 目标为 Spring Boot ≤2.3.0（`alwaysUseFullPath=false`、AntPathMatcher 分支）且 DispatcherServlet 映射在 `/`。
- 存在“公开片段 + 目标受保护路由”的可构造路径，例如公开 `/api/swagger-ui` 白名单、受保护 `/api/flag`。
- 平台/代理不拦截 `%2e` 编码或 `..` 路径段；`urlDecode=true`。

## 利用步骤

1. 确认拦截器判断依据：抓取正常请求看 302/401，观察放行规则涉及哪些原始 URI 子串（如 swagger-ui、actuator）。
2. 确认版本分支：访问一个带 `..` 的路径观察是否 404；Boot ≤2.3.0 且 DispatcherServlet 在 `/` 时可尝试本卡构造。
3. 构造 `/api/<白名单片段>/%2e%2e/<受保护路由>`，即把白名单片段放在前一段、用编码的 `..` 在归一化时消掉它；例如 `/api/swagger-ui/%2e%2e/flag`。
4. 发送请求，若返回受保护 Controller 的响应（而非登录页/403），即绕过成功；失败时尝试 `..%2f`、双斜杠、多余编码等变体。
5. 成功后访问管理接口完成越权操作。

## PoC

```http
GET /api/swagger-ui/%2e%2e/flag HTTP/1.1
Host: target:8080
```

```java
// 被绕过的拦截器形态
public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
    String uri = request.getRequestURI();      // /api/swagger-ui/%2e%2e/flag，含 swagger-ui
    if (uri.contains("swagger-ui")) {
        return true;                           // 放行
    }
    return false;
}
```

说明：原文以 `GET /api;jsessionid=XYZ789/flag;a=1` 的 Burp 回显证明了“原始 URI 与 servletPath 不一致”这一根因（servletPath 显示为 `/api/flag`），并把 `%2e%2e` 列为 Boot ≤2.3.0 的可用 Trick；该条 payload 本身未附独立截图，PoC 未在本机执行。

## 变体与关联

- **同框架的其它路径表示差异**：分号/`;jsessionid`、URL 编码、`//`、尾部 `/`、`SuffixPatternMatch` 后缀（`.do`/`.*`）等，见 [[web-java-framework-spring-custom-auth-path-parsing-bypass]]（该卡已覆盖原始 URI 与路由不一致的通用家族，但对 `alwaysUseFullPath=false` 只作笼统版本提示，未给出本卡的 servletPath 回退构造）。
- **Spring + Shiro 的 `%2e` 变体**：[[web-java-framework-shiro-dot-segment-spring-path-bypass]] 讨论的是 Shiro 规范化丢掉 `.` 段、Spring Boot **>2.3.0** 时按 `{name}` 路由的 CVE-2020-17510；与本卡“≤2.3.0 靠 servletPath 回退消掉 `..`”方向相反，可对照版本判断。
- **Tomcat 层归一化**：CoyoteAdapter 的分号丢弃与 `..` 归一化差异见 [[web-java-component-tomcat-coyoteadapter-semicolon-normalize-parser-differential]]。
- **边界**：Boot >2.3.0、启用 PathPattern、`urlDecode=false`、DispatcherServlet 不在 `/`（pathInfo 非空）、StrictHttpFirewall 开启时该构造失效，需换用其它差异。

## 检测与防御

- 检测：请求 URI 中出现 `%2e`、`..`、`;`、`//`、尾部编码等路径变体且命中管理路由；同一路由出现“原始 URI 含公开片段但 servletPath 为受保护路径”的日志差异。
- 防御：鉴权基于 Spring 实际路由结果（HandlerMethod/规范化路径）而不是原始 URI 字符串；使用 Spring Security `StrictHttpFirewall` 并拒绝编码点段、分号与双斜杠；按版本升级并统一 `alwaysUseFullPath`/PathPattern 配置；对代理/WAF 同时规范化后再匹配规则。
