---
id: web-generic-auth-undertow-semicolon-path-filter-controller-bypass
title: Undertow 分号路径解析差异鉴权绕过：Filter 按分号前路径匹配、Spring Controller 去分号并归一化后匹配 `..;/` 后路径
type: scenario
domain: web
path: web/generic/auth
technique: undertow-semicolon-path-filter-controller-differential
tags:
- java
- undertow
- spring
- auth-bypass
- semicolon
- path-parsing
- parser-differential
- unauthorized
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1216
  verified_at: '2026-12-14T05:15:54+08:00'
  notes: 已对照原文及全部24张图片核对（原文缺 05、13 图）；Undertow handlePath 分号截断与 Spring UrlPathHelper 归一化路径差异、Filter/Controller 匹配行为与原文一致
url: /docs/web/generic/auth/web-generic-auth-undertow-semicolon-path-filter-controller-bypass/
draft: false
kb_aliases:
- Undertow ..;/ 绕过
- Undertow 分号鉴权绕过
- Undertow URL 解析特性
- Filter 分号前路径
- Spring Boot Undertow 未授权访问
---

# 一句话结论

Undertow + Spring Boot 应用中，Undertow 的 `HttpRequestParser` 在分号处截断路径、把分号前的片段作为 Filter 链的匹配路径；而 Spring MVC 的 `UrlPathHelper` 先删除分号内容、再归一化 `/../`，Controller 按归一化后的完整路径匹配。构造 `/admin/..;/index.action` 时，Filter 看到 `/admin/..`（不命中 `*.action` 等鉴权规则），Controller 看到 `/index.action` 并正常执行，从而绕过鉴权 Filter 未授权访问后台。

# 原理

- **Undertow 侧**：`io.undertow.server.protocol.http.HttpRequestParser.handlePath` 解析请求行路径时，遇到 `;` 即进入 `PATH_PARAMETERS` 状态，`beginPathParameters` 把分号前的路径（示例 `/admin/..`）写入 exchange 的 requestPath，分号后的内容作为路径参数处理。Servlet 容器的 Filter 链匹配（`ServletInitialHandler` 从 exchange 取 servletRequestContext/原始 servletPath）使用的正是这个分号前路径。
- **Spring 侧**：`UrlPathHelper.decodeAndCleanUriString` 调用 `removeSemicolonContent` 删除分号及其后内容，再 `getSanitizedPath` 归一化 `/./`、`/../`，得到 `/index.action`（或 `/admin/index.action`），`getHandlerInternal` 用它做 Controller 路由匹配。
- **差异成因**：两个解析器对同一 URL 的"有效路径"理解不同——Undertow 在 `;` 处截断且不归一化，Spring 删除分号内容后把 `..` 归一化掉。Filter 与 Controller 因此看到两个不同的路径，鉴权规则与路由规则各命中各的。
- **与 Tomcat 的区别**：Tomcat 的 `CoyoteAdapter.postParseRequest` 先用 `parsePathParameters` 删除分号、再 `normalize` 归一化，Filter 与 Controller 使用同一个归一化后的 URI（示例 `/index.action`），不存在该歧义。
- **成立条件**：Filter 的 URL 匹配规则能匹配"分号前路径"却不匹配"归一化后路径"（典型是扩展名规则 `*.action`，或精确路径规则），而 Controller 恰好匹配归一化后路径。

# 触发条件

- 目标使用 Undertow 作为 Servlet 容器（Spring Boot 可换 Undertow 启动器），鉴权依赖 Filter/`FilterRegistrationBean`/`@WebFilter` 的 URL 匹配。
- Filter 使用扩展名（如 `*.action`、`*.do`）或精确路径规则，而非覆盖全部路径的前缀规则。
- 存在可通过归一化后路径访问的敏感 Controller/后台页面。
- 应用未在网关/WAF 层对含 `;`、`..` 的路径做统一拒绝或归一化。

# 利用步骤

1. 确认容器：响应头/错误页/特征（Spring Boot + Undertow 常见 `XNIOWorker` 线程名、`Server` 头不明显）或已知技术栈。
2. 用正常路径访问受保护接口，记录鉴权 Filter 的拦截行为（如 302 到登录页）。
3. 构造分号截断 + 父目录归一化路径：`/admin/..;/index.action`、`/admin/..;/admin/index.action`；Filter 匹配 `/admin/..`，Controller 匹配 `/index.action` 或 `/admin/index.action`。
4. 按目标路由调整穿越层级与分号位置（`/a/..;/b/...`、`/..;/`），观察是否直接返回后台内容而非登录跳转。
5. 成功后按授权范围验证危害（读取后台页面/接口），不进行破坏性操作。

# PoC

```http
GET /admin/..;/index.action HTTP/1.1
Host: target

HTTP/1.1 200 OK
# Filter 规则 *.action 看到路径 /admin/..（不匹配，放行）
# Spring Controller 匹配归一化后的 /index.action，返回后台内容
```

对照：
- Tomcat 下同一请求被 `parsePathParameters`+`normalize` 统一成 `/index.action`，Filter 正常拦截；
- Undertow 下把 Filter 规则改为 `/admin/..` 才会命中，证明 Filter 使用的是分号前路径。

# 变体与关联

- 同类分号路径鉴权绕过（不同容器/框架/产品）：[[web-generic-auth-newbeemall-semicolon-admin-bypass]]（Spring 拦截器 `getRequestURI` 前缀判断 + `/;/admin/index`）、[[web-generic-auth-f5-bigip-cve-2020-5902-tmui-semicolon-path-bypass-tmsh-rce]]（BIG-IP TMUI `/..;/`）、[[web-generic-auth-jersey-getpath-isbasefile-semicolon-dot-jwt-bypass]]（Jersey `getPath`）、[[web-generic-auth-login-filter-extension-whitelist-semicolon-bypass]]（Filter 取 getRequestURI 扩展名 + `;.png`）。
- 通用思路：容器/框架对 `;`、`..`、编码的解析差异导致 Filter 与路由看到不同路径，见 [[web-generic-auth-403-resource-suffix-path-dictionary-bypass]]。
- 变体：`..;/` 也可用于绕过基于路径前缀的 WAF/网关规则；Spring 侧 `removeSemicolonContent` 的开关（`UrlPathHelper.setRemoveSemicolonContent(false)`）会改变行为，审计时需确认配置。

# 检测与防御

- 防御：鉴权不要依赖 Filter 的 URL pattern 与容器路径解析，改为在 Filter 内取规范化后的完整请求路径（或使用 Spring Security 的 `AntPathRequestMatcher` 统一处理）；网关层拒绝或规范化含 `;`、`..` 的路径；敏感接口做二次鉴权。
- 检测：访问日志中出现 `..;/`、`;` 夹杂的异常路径且返回 200/后台内容；同一会话先访问登录页随后直接访问后台；WAF 规则命中分号路径穿越。
- 运营：升级/确认 Undertow 与 Spring 版本行为；对 Filter 规则做容器级回归测试（Tomcat/Undertow 双环境）；代码审计时搜索 `FilterRegistrationBean.addUrlPatterns`、`@WebFilter(urlPatterns)` 的扩展名/精确路径规则。
