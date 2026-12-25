---
id: web-java-framework-satoken-url-filter-semicolon-suffix-exclude-bypass
title: Sa-Token URL 过滤不全：checkRequestPath 只防 ./ 与编码、不防分号，后缀放行规则可用 /acc/isLogin;.js 绕过鉴权
type: scenario
domain: web
path: web/java/framework
technique: satoken-semicolon-matrix-param-suffix-exclude-auth-bypass
tags:
- web
- java
- sa-token
- auth-bypass
- filter-bypass
- semicolon
- matrix-parameter
- ant-path
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1167
  verified_at: '2026-12-13T15:39:56+08:00'
  notes: 已对照原文与10张图片核对：SaServletFilter的match/notMatch流程、checkRequestPath的INVALID_CHAR([./,反斜杠,%2e,%2f,%5c,%25]与..检查)、getRequestPath取自getRequestURI、/acc/isLogin;.js命中/**/*.js放行规则并200返回业务数据均与截图一致；原文未给版本，未填affected_versions
url: /docs/web/java/framework/web-java-framework-satoken-url-filter-semicolon-suffix-exclude-bypass/
draft: false
kb_aliases:
- Sa-Token 分号绕过
- SaToken URL 过滤
- addExclude /**/*.js 绕过
- 权限绕过 ;.js
- SaPathCheckFilterForServlet
- 矩阵参数鉴权绕过
---

## 一句话结论

Sa-Token 的 `SaPathCheckFilterForServlet`/`checkRequestPath` 只过滤 `./`、`\`、`..` 以及 `.`、`/`、`\` 的 URL 编码（`%2e`/`%2f`/`%5c`/`%25`），**没有处理分号**；当业务把放行规则写成后缀通配形式（如 `.addInclude("/**").addExclude("/**/*.js", "/acc/doLogin")`）时，请求 `/acc/isLogin;.js` 会被 Ant 规则当作"以 .js 结尾的静态资源"命中 exclude 而跳过登录校验，但 Servlet 路由会剥离 `;` 之后的矩阵参数、仍分派到受保护的 `/acc/isLogin`，造成未授权访问（原文实测：`/acc/isLogin` 返回"没有登录"，`/acc/isLogin;.js` 返回 200 业务数据）。

## 原理

- **过滤器结构**：`SaServletFilter#doFilter` 依次执行 `SaRouter.match(includeList).notMatch(excludeList).check(...)`；匹配用的是 `SaRouter.isMatchCurrURI`，路径取自 `SaHolder.getRequest().getRequestPath()`，即 `cutPathPrefix(request.getRequestURI())`——**原始请求 URI（含矩阵参数）**。
- **Sa-Token 自带的安全检查**：`SaPathCheckFilterForServlet#doFilter` 调用 `SaStrategy.instance.checkRequestPath`，其 `INVALID_CHAR = ["./", "\\", "%2e", "%2f", "%5c", "%25"]`，并额外拒绝包含 `..` 或 `\` 的路径，命中即抛 `PathInvalidException`。它防范的是"`/public/../acc/isLogin` 这类穿越把免鉴权前缀变成受保护路径"的绕过。
- **分号缺口**：分号 `;` 是 URL 矩阵参数分隔符，Servlet 容器/Tomcat 默认会剥离 `;` 及其后的路径参数，Spring 路由按剥离后的路径匹配 controller；而 Ant 通配匹配器对**原始路径字符串**做后缀匹配。Sa-Token 的非法字符表没有 `;`，于是两条路径视图出现差异。
- **规则写法的关键差异**：
  - exclude 为前缀形式（如 `/public/**`）：用 `../` 穿越会被 `checkRequestPath` 的 `..` 检查拦截，分号也帮不上忙（`/public;x/../acc/isLogin` 之类仍需跨越受保护路径）；
  - exclude 为后缀形式（如 `/**/*.js`，用于放行静态资源）：`/acc/isLogin;.js` 在 Ant 视角"以 `.js` 结尾"→ 命中 exclude → `notMatch` 为 true → 不执行认证 lambda；路由视角"`/acc/isLogin`"→ 进入受保护的 controller。两端视图不一致导致绕过。
- **为什么成立**：安全检查看到的是带矩阵参数的原始 URI，路由执行使用的是剥离参数后的路径；Sa-Token 的防御只枚举了穿越字符，没有把分号纳入不一致面。类似问题在 Shiro anon 通配、Jersey `isBaseFile` 等"安全检查与路由解析不一致"的场景中反复出现。
- **验证**：`/acc/doLogin` 正常 200（放行接口）；未登录访问 `/acc/isLogin` 返回"没有登录"（被拦截）；`/acc/isLogin;.js` 返回 200 且返回业务数据（`{"code":200,"msg":"是否登录: false"...}`）。
- **修复**：在 `checkRequestPath` 的自定义实现或网关层把 `;`、`%3b`（必要时 `%253b`）加入非法字符；放行规则改用精确路径白名单而非后缀通配；或在路由层关闭矩阵参数/统一规范化。

## 触发条件

- 应用使用 Sa-Token 的过滤器注解/自定义 `SaServletFilter`，安全规则以 include/exclude 通配配置。
- exclude 中存在按后缀匹配的放行规则（`/**/*.js`、`*.css`、`*.png` 等），或其他可被矩阵参数改变匹配结果的通配。
- 后端 Servlet/Spring 路由会剥离 `;` 路径参数并照常分派（Tomcat 默认行为）。
- 受保护接口未做二次鉴权（仅依赖 Sa-Token 路由级过滤），未登录可访问即产生实际危害。

## 利用步骤

1. 识别目标使用 Sa-Token（登录接口/响应特征、默认 "sa-token" 头、报错文案），并通过源码/文档/配置确认放行规则是否为后缀通配（如 `addExclude("/**/*.js", ...)`）。
2. 选取受保护接口路径，附加与 exclude 后缀一致的矩阵参数：`/protected/path;.js`（或 `;.css`、`;.png` 等）。
3. 未登录直接请求，观察是否不再返回"没有登录"/401/403，而是业务数据或 200。
4. 对多个受保护接口批量尝试（包括带参数的、POST 的、下载类的），确认绕过面。
5. 若前置网关拦截原始 `;`，尝试 `%3b` 编码（容器是否把它当参数分隔符需实测）；`..`/编码穿越变体则通常被 Sa-Token 自带检查拦截。
6. 记录可未授权访问的接口清单，评估数据与操作影响。

## PoC

```bash
# 放行规则（易受攻击的写法）
# .addInclude("/**").addExclude("/**/*.js", "/acc/doLogin")

# 正常放行
curl -i 'http://target/acc/doLogin'
# 未登录被拦截
curl -i 'http://target/acc/isLogin'          # -> {"code":500,"msg":"没有登录"...}
# 分号 + 静态后缀命中 exclude，路由仍到 /acc/isLogin
curl -i 'http://target/acc/isLogin;.js'      # -> 200 {"code":200,"msg":"是否登录: false"...}
```

```java
// 修复方向：把分号及编码也纳入非法字符（自定义 checkRequestPath 或网关规则）
String[] INVALID_CHAR = {"./", "\\", "%2e", "%2f", "%5c", "%25", ";", "%3b", "%253b"};
```

## 变体与关联

- 同类"安全检查与路由解析不一致"框架绕过：[[web-java-framework-shiro-anon-wildcard-dotdot-semicolon-unauth-file-download]]、[[shiro-semicolon-bypass-uploadify-uploadfile-jsp-webshell]]（Shiro anon 通配 + 分号）、[[web-generic-auth-jersey-getpath-isbasefile-semicolon-dot-jwt-bypass]]（Jersey `getPath` + `;.` 跳过 JWT）。
- 通用后缀字典探测：[[web-generic-auth-403-resource-suffix-path-dictionary-bypass]]（对 403 路径批量尝试 `.css`/`;a.css`/`../` 等变体）。
- 变体：后缀换成 exclude 中出现的任意静态后缀（`.css/.png/.js`）；若规则是"路径包含某前缀才放行"，可尝试 `;` 前后组合；`%3b` 编码在部分容器/网关下也可达。
- 边界：放行规则为精确路径、filter 额外拒绝 `;`/编码、网关做路径规范化（拒绝矩阵参数）、接口内部有二次鉴权时，该绕过失效。

## 检测与防御

- 代码层：Sa-Token 自定义 `checkRequestPath` 或网关规则中加入 `;`、`%3b`、`%253b`；安全放行一律用精确路径，避免 `/**/*.js` 这类后缀通配；对同一路径的矩阵参数变体做回归测试。
- 架构层：在反向代理/网关统一做路径规范化并拒绝含 `;` 的路径参数；Tomcat 可配置拒绝/剥离矩阵参数；受保护接口保持二次鉴权。
- 检测：监控 URL 中出现 `;` 紧跟静态后缀（`;.js`、`;.css`、`;.png`）且路径与静态资源无关的请求；关注未登录会话对业务接口的 200 访问与同路径多变体枚举行为。
