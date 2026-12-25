---
id: web-java-framework-shiro-ajp-include-request-uri-acl-bypass
title: Shiro WebUtils.getRequestUri 读取 AJP 注入的 javax.servlet.include.request_uri + 分号截断：/;/admin/page 让 ACL 看到 / 而 Spring 路由到 /admin/page（SHIRO-760）
type: scenario
domain: web
path: web/java/framework/shiro
technique: shiro-ajp-include-request-uri-semicolon-path-acl-bypass
tags:
- java
- shiro
- ajp
- auth-bypass
- path-parsing
- spring
- access-control
- include-attribute
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-22'
updated: '2026-11-22'
verification:
  verified_by: verifier-V1004
  verified_at: '2026-11-22T03:41:19+08:00'
  notes: 已对照原文核对：WebUtils.getRequestUri 优先读 javax.servlet.include.request_uri 并跳过 if(uri==null) 补丁分支、decodeAndCleanUriString 截断分号后 /;/admin/page 变 /、Spring UrlPathHelper 的 removeSemicolonContent 与 getSanitizedPath 还原 /admin/page、include.servlet_path 需置空，均与原文及截图一致；SHIRO-760 与原文 issue 对应；挑战环境已完整打通。
url: /docs/web/java/framework/shiro/web-java-framework-shiro-ajp-include-request-uri-acl-bypass/
draft: false
kb_aliases:
- SHIRO-760
- Shiro AJP 绕过
- javax.servlet.include.request_uri 鉴权绕过
- Shiro include 属性绕过
- Shiro WebUtils.getRequestUri bypass
---

## 一句话结论

当 Tomcat AJP 连接器（8009）可达时，攻击者可以在 AJP 请求中直接注入 `javax.servlet.include.request_uri` 等 Servlet 属性。Shiro 的 `WebUtils.getRequestUri` 优先读取该属性，取到非空值后跳过「由 contextPath + servletPath + pathInfo 重建 URI」的分支（上一次路径穿越修复的补丁点），随后 `decodeAndCleanUriString` 把 `;` 及其后内容截掉：`/;/admin/page` 变成 `/`，不匹配 `/admin/*` 规则；而同一条请求到 Spring 的 `UrlPathHelper` 时，`removeSemicolonContent` 去掉 `;`、`getSanitizedPath` 折叠重复斜杠，得到 `/admin/page` 并正常路由到受保护 controller，形成「Shiro 放行、Spring 执行」的鉴权绕过。

## 原理

- **Shiro 的 URI 取值链**：`WebUtils.getPathWithinApplication(request)` → `getRequestUri(request)`。`getRequestUri` 第一步执行 `request.getAttribute("javax.servlet.include.request_uri")`；只要该属性非空，就**不会**进入 `if (uri == null)` 分支。历史上 Shiro 对路径穿越类越权的修复正是改在这个分支里的 URI 重建逻辑，因此从外部控制该属性等于绕开补丁点。
- **为什么 AJP 能控制它**：AJP 是前置 Web 服务器（Apache/httpd 等）与 Tomcat 之间的二进制协议，Tomcat 的 `AbstractAjpProcessor` 在解析到 `SC_A_REQ_ATTRIBUTE` 类型的属性时会直接 `request.setAttribute(name, value)`。该连接器默认信任对端，客户端自行构造 AJP 包即可把任意 `javax.servlet.include.*` 属性与值送进 request，不经过任何 HTTP 前端过滤。
- **Shiro 侧的清洗**：`normalize(decodeAndCleanUriString(request, uri))` 中，`decodeAndCleanUriString` 先做 URL 解码，再取 `uri.indexOf(';')`，`semicolonIndex != -1` 时返回 `uri.substring(0, semicolonIndex)`。对 `/;/admin/page`，分号在索引 1，返回 `/`。Shiro 的 `/admin/*` 规则匹配的是「/」，自然不拦截。
- **Spring 侧的恢复**：Spring MVC 的 `UrlPathHelper.getPathWithinApplication` 走自己的解析：`removeSemicolonContent("/;/admin/page")` 得到 `//admin/page`，`getSanitizedPath` 把连续 `/` 折叠为 `/admin/page`，最终交给 `RequestMappingHandlerMapping` 的路径恰好是 `/admin/page`，命中管理端 controller。`removeSemicolonContent` 只处理分号、不处理 `..` 和 `.`，所以老式的 `/xxx;/../` 虽然骗过 Shiro 却匹配不到 Spring handler，必须用「分号后接正常路径」的形态。
- **`include.servlet_path` 需置空**：Spring 在拼接剩余路径时依赖 include 属性。若把 `javax.servlet.include.servlet_path` 设为 `/`，交给 HandlerMapping 的路径会变成不带前导 `/` 的 `admin/page`，匹配失败；因此构造时把 `servlet_path` 置为 `""`、`path_info` 置为 `/`，让 `request_uri` 的完整路径生效。
- **根因**：同一请求被鉴权组件（Shiro）与路由组件（Spring）用不同的规范化和属性来源解读；再叠加 AJP 层对 include 属性的无条件信任，使攻击者能独立控制两套解析的输入。

## 触发条件

- Tomcat 开启 AJP Connector 且 8009 对攻击者可达（直接暴露，或前置代理可被绕过/SSRF 到 8009）。
- 应用用 Shiro 做路径 ACL（如 `/admin/* = authc`），受保护路由由 Spring MVC 提供。
- 目标 Shiro 版本仍存在「`getRequestUri` 优先信任 include.request_uri」的问题（对应 SHIRO-760；文中挑战环境为当时最新版）。
- 受保护 controller 的路径可由 `request_uri` 经 Spring 清洗后精确得到（如 `/admin/page`、`/admin/upload`）。

## 利用步骤

1. 确认 8009 可达并说 AJP 协议（AJP13 握手/known secret 探测）。
2. 用 AJP 客户端（如 AJPy）构造请求，URI 可设为 `/`（或任意非受保护路径），并附加三个属性：
   - `javax.servlet.include.request_uri` = `/;/admin/page`（分号前缀伪造，让 Shiro 截断后只剩 `/`）
   - `javax.servlet.include.path_info` = `/`
   - `javax.servlet.include.servlet_path` = `""`
3. 发送后观察响应：Shiro 过滤器链按 `/` 匹配放行；Spring 把 `request_uri` 清洗成 `/admin/page` 并调用对应 controller，返回管理页面/接口结果。
4. 对需要 POST/上传的受保护接口同理（如把 request_uri 设为 `/;/admin/upload`），配合 AJP 直接携带 body，可完成未授权上传等操作；与 AJP 文件包含组合可进一步 RCE。
5. 验证时对比普通 HTTP 请求：正常 HTTP 下 Shiro 会用真实 URI 命中 `/admin/*` 拦截，只有经 AJP 注入 include 属性时才出现放行。

## PoC

```python
from ajpy.ajp import AjpForwardRequest, AjpResponse

# 逻辑骨架：AJPPy/自实现 AJP 客户端均可
conn = AjpClient("target", 8009)
attrs = [
    ("javax.servlet.include.request_uri", "/;/admin/page"),
    ("javax.servlet.include.path_info", "/"),
    ("javax.servlet.include.servlet_path", ""),
]
resp = conn.perform_request("/", method="GET", attributes=attrs)
print(resp.body)   # 未授权拿到 /admin/page 的响应
```

Shiro 关键代码路径（调试视角）：

```java
// WebUtils.getRequestUri: 属性非空则跳过 URI 重建（补丁所在分支）
String uri = (String) request.getAttribute(INCLUDE_REQUEST_URI_ATTRIBUTE);
if (uri == null) { uri = valueOrEmpty(request.getContextPath()) + "/"
        + valueOrEmpty(request.getServletPath()) + valueOrEmpty(request.getPathInfo()); }
return normalize(decodeAndCleanUriString(request, uri));

// decodeAndCleanUriString: 取分号前内容
int semicolonIndex = uri.indexOf(';');
return semicolonIndex != -1 ? uri.substring(0, semicolonIndex) : uri;  // "/;/admin/page" -> "/"
```

说明：该链在挑战环境完整打通（Shiro 放行 + Spring 路由到管理接口）；AJP 在最新 Tomcat 中默认关闭，实际利用面取决于 8009 是否暴露。

## 变体与关联

- 同类「Shiro 与 Spring 路径解析差异」但走普通 HTTP 的形态：[[web-java-framework-shiro-spring-path-auth-bypass]]（CVE-2020-1957 等 `..;/`、编码、trim 差异）；本卡的输入来源是 AJP 注入的 include 属性，触发条件与 PoC 不同。
- 分号路径在 Shiro 规则匹配中的其他绕过：[[web-java-framework-shiro-trailing-slash-rule-order-anon-bypass]]、[[web-java-framework-shiro-anon-wildcard-dotdot-semicolon-unauth-file-download]]。
- AJP 侧原语：[[web-java-component-tomcat-cve-2020-1938-ajp-include-attribute-jsp-rce]]（include 属性让 JspServlet 编译任意文件）以及本篇文章拆出的 AJP multipart 上传卡；两者可与本卡串成「AJP 未授权访问受保护上传接口 → 上传 → 包含执行」。
- 若目标不能直连 8009，可考虑 SSRF/内网横向到 AJP 端口；AJP 的 `secret` 未配置或弱口令时同样可被伪造。

## 检测与防御

- **修复**：升级到修复 SHIRO-760 的 Shiro 版本；或在使用 Shiro ACL 前对 `javax.servlet.include.*` 属性做显式校验，不信任外部可控的 include 属性。
- **网络**：不需要 AJP 时移除 AJP Connector；必须使用时绑定 127.0.0.1、配置强 `secret`/`requiredSecret`，并只允许前置 Web 服务器访问 8009。
- **检测**：AJP 端口出现非预期客户端；AJP 请求携带 `javax.servlet.include.request_uri/path_info/servlet_path`；同一来源对 `/;/...` 形态路径的请求（尤其经 AJP 到达应用日志的路径与前端访问日志不一致）；Shiro 放行但 Spring 访问日志出现 `/admin/*` 的请求。
- **加固**：在网关层对分号路径、重复斜杠做统一规范化后再鉴权；对关键接口增加二次权限校验（方法级注解/服务层校验），不要只依赖路径 ACL。
