---
id: web-generic-auth-nuxeo-authenticationfilter-semicolon-tomcat-path-normalization-acl-bypass
title: Nuxeo NuxeoAuthenticationFilter ACL 绕过：getRequestedPage 在分号处截断命中 login.jsp 白名单，Tomcat 把 /..;/ 规范化后路由到受保护 servlet
type: scenario
domain: web
path: web/generic/auth
technique: nuxeo-getrequestedpage-semicolon-truncation-tomcat-path-normalization-acl-bypass
tags:
- java
- nuxeo
- tomcat
- auth-bypass
- path-normalization
- semicolon
- acl-bypass
- parser-differential
- unauthenticated
cve: []
severity: high
confidence: high
affected_versions: Nuxeo 分支 8（原文：漏洞的版本是在 Nuxeo 的分支 8 上面；复现镜像 nuxeo:8，源码 nuxeo-8.10-SNAPSHOT）
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1396
  verified_at: '2026-12-19T22:50:03+08:00'
  notes: 已对照原文源码、请求响应与 PPT 截图核对 getRequestedPage 分号截断与 Tomcat /..;/ 规范化；affected_versions 核对原文“漏洞的版本是在 Nuxeo 的分支 8 上面”后保留；修复 NXP-24645 已在卡内
url: /docs/web/generic/auth/web-generic-auth-nuxeo-authenticationfilter-semicolon-tomcat-path-normalization-acl-bypass/
draft: false
kb_aliases:
- Nuxeo 鉴权绕过
- NuxeoAuthenticationFilter ACL 绕过
- getRequestedPage 分号截断
- Nuxeo login.jsp;/..;/ 绕过
- Tomcat ..;/ 路径规范化差异
- Nuxeo 未授权访问
- Nuxeo 路径解析差异
---

## 一句话结论

Nuxeo 的 `NuxeoAuthenticationFilter.bypassAuth()` 用 `getRequestedPage()` 取「requestURI 去掉 contextPath 后在第一个 `;` 处截断」的结果，再与未认证 URL 前缀白名单（含 `login.jsp`）做 `startsWith` 匹配；Tomcat 则把 `;` 之后当路径参数、把 `/..;/` 当 `..` 规范化后再路由。于是 `GET /nuxeo/login.jsp;/..;/oauth2Grant.jsp` 在过滤器眼里是白名单里的 `login.jsp`（免认证），到 Tomcat 眼里却是 `/oauth2Grant.jsp`（受保护 JSP）——不登录即可触达 context 内任意 servlet/JSP。

## 原理

- **过滤器如何取路径**：`NuxeoAuthenticationFilter` 映射 `/*`。`bypassAuth()` 调 `getRequestedPage(httpRequest)`，后者取 `requestURI` 减去 `contextPath + "/"`，随后 `int i = requestedPage.indexOf(';'); return i == -1 ? requestedPage : requestedPage.substring(0, i);`——第一个分号及其后的所有字符被直接丢弃。`bypassAuth()` 再遍历 `unAuthenticatedURLPrefix`，任一 `requestPage.startsWith(prefix)` 成立即返回 true，跳过登录校验。
- **容器侧如何路由**：Tomcat 的 `CoyoteAdapter.postParseRequest()` 经 `convertURI` 设置 `decodedUriMB` 为规范化结果 `/nuxeo/oauth2Grant.jsp`；`Mapper.internalMapWrapper()` 算出 `wrapperPath=/oauth2Grant.jsp`；`Request.getServletPath()` 返回的就是 `mappingData.wrapperPath`，`JspServlet.service()` 以 `request.getServletPath()` 作为 `jspUri` 执行 JSP。对 Tomcat 来说 `/login.jsp;/..;/oauth2Grant.jsp` 中 `;` 到下一个 `/` 之间是路径参数，`/..;/` 等价于 `..`，最终落到 `/oauth2Grant.jsp`——与 Nuxeo 截断出的 `login.jsp` 完全不同。
- **三方结果对照**：`/login;foo` → ACL 得 `/login`，容器得 `/login`；`/login;foo/bar;quz` → ACL 得 `/login`，容器得 `/login/bar`；`/login;/..;/admin` → ACL 得 `/login`，容器得 `/login/../admin`。只要容器侧规范化能把「看起来是公开页」的 URL 改写到受保护路径上，前缀白名单就被击穿。
- **为什么能成**：`login.jsp` 本身不在 `NuxeoAuthenticationFilter` 的 filter-mapping 里（web.xml 中只映射了 `/oauthGrant.jsp`、`/oauth/*` 等），是天然未认证页面，又被列进 `unAuthenticatedURLPrefix` 前缀；任何以 `login.jsp` 开头的截断结果都直接 `bypassAuth=true`。而 Tomcat 只按自己的规则规范化 URL，不会参考 Nuxeo 的判断。原文也指出 Nuxeo 的这种写法在 WildFly、JBoss、WebLogic 等容器上可能是安全的，在 Tomcat 下才出现可利用的差异——根因是「应用层自写的路径截断」与「Servlet 容器路径规范化」不一致。
- **验证现象**：直接 `GET /nuxeo/oauth2Grant.jsp` 返回 302 跳转 `login.jsp?requestedUrl=oauth2Grant.jsp`；`GET /nuxeo/login.jsp;/..;/oauth2Grant.jsp` 返回 500 `java.lang.NullPointerException`（`oauth2Grant.jsp` 第 103 行 `request.getUserPrincipal().getName()` 因未登录为空），说明请求确实进入了受保护 JSP，只是没有用户上下文而抛错——ACL 已被绕过。

## 触发条件

- Nuxeo 部署在 Tomcat 上（原文在 Tomcat 7 复现；差异来源是容器对 `;` 路径参数与 `..` 的规范化行为）；
- 应用启用 `NuxeoAuthenticationFilter`，未认证前缀白名单含 `login.jsp`（或任意可被截断拼出的公开页面前缀），且目标 servlet/JSP 在同一 context 下能由 `/..;/` 改写得到；
- 攻击者只需 HTTP 访问权限，无需任何凭据。

## 利用步骤

1. 找到受保护目标页（如 `oauth2Grant.jsp`，或后链里的 `create_file.xhtml`），确认直接访问会 302 到 `login.jsp`。
2. 在目标路径前拼 `login.jsp;/..;/`：`/nuxeo/login.jsp;/..;/<目标>`，让 Nuxeo 侧截断结果为 `login.jsp`、Tomcat 侧规范化结果为 `/<目标>`。
3. 发送请求；若不再 302、而是 500 或业务响应，说明已越过 `NuxeoAuthenticationFilter`，无会话直接进入目标 servlet。
4. 把该未授权访问能力接到 `*.xhtml`（Seam/JSF 页面）等入口上，配合后续组件漏洞完成利用（见关联卡）。

## PoC

```http
GET /nuxeo/login.jsp;/..;/oauth2Grant.jsp HTTP/1.1
Host: <target>:8080
```

- 对照：`GET /nuxeo/oauth2Grant.jsp` → `302`，`Location` 含 `login.jsp?requestedUrl=oauth2Grant.jsp`。
- 利用：上表请求 → `500`，异常栈指向 `oauth2Grant.jsp` 第 103 行 `request.getUserPrincipal().getName()` 的 `NullPointerException`。

## 变体与关联

- 同类「过滤器/容器路径解析差异」：[[web-generic-auth-f5-bigip-cve-2020-5902-tmui-semicolon-path-bypass-tmsh-rce]]（`login.jsp/..;/` 形态）、[[web-generic-auth-undertow-semicolon-path-filter-controller-bypass]]、[[web-generic-auth-oa-jsf-sessionfilter-loginjsf-semicolon-bypass]]、[[web-generic-auth-newbeemall-semicolon-admin-bypass]]。本卡的差异点：应用层自己写 `getRequestedPage` 在分号处截断后做前缀白名单，Tomcat 的 `/..;/` 规范化把截断出的「公开页」改写为任意路径。
- 变体：截断字符取决于应用实现（`;`、`,` 等）；目标可从 JSP 换成同一 context 下任意 servlet 映射（如 `*.xhtml` 的 Seam 入口）。
- 修复：NXP-24645 把 `getRequestedPage` 改为用 `httpRequest.getServletPath()`（加 pathInfo）取路径，与 Tomcat 的 `wrapperPath` 对齐并去掉截断逻辑。
- 后续链：未认证触达 `create_file.xhtml` 后接 Seam `actionMethod` 双重 EL 注入，见 [[web-java-expression-jboss-seam-actionmethod-safeactions-double-el-evaluation-rce]]。

## 检测与防御

- 检测：URI 中同时出现 `;` 与 `..` 的 `;/..;/`、`;/../` 模式，或 `login.jsp;` 后紧跟其他路径的请求；过滤器侧出现「未认证放行但容器实际路由到受保护资源」的 500 异常栈。
- 防御：未认证白名单应使用容器规范化后的路径（`getServletPath()` 加 pathInfo）做精确匹配（`equals`），不要基于 requestURI 截断做 `startsWith` 前缀匹配；升级 Nuxeo 至含 NXP-24645 修复的版本；Tomcat 前可对 URI 中的 `;` 与 `..` 组合做严格拒绝作为纵深防御。
