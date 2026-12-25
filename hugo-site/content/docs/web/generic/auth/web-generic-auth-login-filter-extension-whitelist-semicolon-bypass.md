---
id: web-generic-auth-login-filter-extension-whitelist-semicolon-bypass
title: 登录过滤器按 getRequestURI 取扩展名匹配静态资源白名单：接口后接 ;.png 分号路径参数绕过登录
type: scenario
domain: web
path: web/generic/auth
technique: login-filter-extension-whitelist-semicolon-bypass
tags:
- web
- auth
- auth-bypass
- java
- servlet-filter
- semicolon
- path-parsing
- whitelist
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1065
  verified_at: '2026-12-11T12:50:47+08:00'
  notes: 已对照原文35张图核对：LoginFilter的pageName/endName截取与passUrlList白名单、动态调试uri=/StudentManage/getTeacher;.png、无Cookie的;.png请求返回教师JSON均一致；已修正PoC响应头为text/json
url: /docs/web/generic/auth/web-generic-auth-login-filter-extension-whitelist-semicolon-bypass/
draft: false
kb_aliases:
- LoginFilter 分号绕过
- ;.png 绕过登录
- 扩展名白名单鉴权绕过
- 静态资源后缀绕过登录
- getRequestURI 取后缀绕过
- 矩阵参数扩展名绕过
---

## 一句话结论

传统 JavaWeb 的登录过滤器用 `request.getRequestURI()` 原始 URI 截取“页面名/扩展名”，再与静态资源白名单（`png`、`css`、`js` 等）做 equals 比较；在任意受保护 Servlet 路径后追加 `;.png`，过滤器看到扩展名为 `png` 而跳过登录检查，Tomcat 又把 `;.png` 当作路径参数剥离后正常路由到原 Servlet，未登录即可访问只要求登录的业务接口。

## 原理

- 过滤器逻辑（典型实现）：

  ```java
  String uri = req.getRequestURI();          // 原始 URI，未归一化
  String pageName = uri.substring(uri.lastIndexOf("/") + 1);   // 最后一段
  String endName  = uri.substring(uri.lastIndexOf(".") + 1);   // 最后一个点之后
  boolean needLogin = true;
  for (String passUrl : passUrlList) {       // {"login.jsp","css","js","jpg","loginUrl","png"}
      if (passUrl.equals(pageName) || passUrl.equals(endName)) {
          needLogin = false;                 // 命中静态资源白名单，跳过登录
      }
  }
  ```

- `getRequestURI()` 返回客户端请求行里的原始 request-target（含 context path 与 `;` 路径参数），**不做归一化、不解码、不剥离矩阵参数**。请求 `/StudentManage/getTeacher;.png` 时，`endName` 截取到的就是 `png`，与白名单相等，`needLogin=false`。
- Tomcat 在 Servlet 映射前会把路径段中 `;` 之后到下一个 `/` 之前的内容当作路径参数（matrix parameter）剥离：`getTeacher;.png` 对路由而言等同于 `getTeacher`，仍命中 `@WebServlet("/getTeacher")` 的 Servlet。
- 两边对“同一个 URL 是什么”的理解不一致：过滤器按原始字符串取扩展名判定为“静态资源”，容器按剥离分号参数后的路径路由到业务接口，于是形成鉴权绕过。
- 影响边界：只绕过该登录过滤器。若某些路径另挂了角色过滤器（如 `/admin/*` 上再校验 `userType==1` 的 AuthenticationFilter），这部分接口仍需管理员会话；但所有仅由 LoginFilter 保护的普通用户接口均可未授权访问。

## 触发条件

- 登录过滤器（Filter/拦截器）用 `getRequestURI()` 等未规范化字符串提取扩展名/文件名，并与静态资源白名单（`png`、`css`、`js`、`jpg` 等）做相等或不严谨比较。
- 过滤器对目标业务路径生效（`/*` 或包含目标目录），且目标接口自身没有二次会话/权限校验。
- 容器支持 `;` 路径参数（Tomcat、JBoss 等常见）并在路由时剥离。
- 白名单里存在不带点的扩展名或可被 `;` 后缀命中的条目。

## 利用步骤

1. 阅读 `web.xml`/注解，确认 LoginFilter 的映射范围与放行名单；识别其取 URI 的方式（`getRequestURI()` 尤为可疑）。
2. 找一个人有登录态才可访问的业务接口（如查询教师/学生信息的 Servlet），不带 Cookie 直接访问，确认被重定向到登录页或返回错误页作为基线。
3. 在路径末段追加 `;.png`（白名单外的写法如 `;.css`、`;.js` 按白名单调整），重新发送：`GET /<context>/getTeacher;.png?teacherNo=T001`。
4. 观察响应：不再跳登录页且返回业务 JSON/HTML 即绕过成功；可据返回数据确认鉴权确实被跳过。
5. 对同过滤器下的其他接口批量套用同一后缀，枚举可未授权访问的功能面，再结合 SQL 注入、IDOR 等 sink 扩大危害。

## PoC

基线（预期 302/错误页）：

```http
GET /StudentManage/getTeacher?teacherNo=T001 HTTP/1.1
Host: target:8080
```

绕过（原文实测，无 Cookie 返回教师信息 JSON）：

```http
GET /StudentManage/getTeacher;.png?teacherNo=T001 HTTP/1.1
Host: target:8080
```

```text
HTTP/1.1 200 OK
Content-Type: text/json;charset=utf-8

{"teacherNo":"T001","teacherName":"李老师","gender":1,...}
```

说明：原文通过动态调试确认 `uri` 为 `/StudentManage/getTeacher;.png`、`pageName` 为 `getTeacher;.png`、`endName` 为 `png`，命中白名单条目 `png` 后 `needLogin` 从 true 变为 false；Tomcat 将 `;.png` 作为路径参数剥离后路由到 `/getTeacher`。

## 变体与关联

- 后缀按白名单替换：`;.css`、`;.js`、`;.jpg`、`;.ico` 等；白名单若含 `login.jsp` 也可构造 `;login.jsp`。
- 位置变体：`;.png` 可放在中间路径段（如 `/a;.png/b`），按过滤器取最后一段还是取整串扩展名调整；也可尝试 `%3B` 编码分号、大小写变体。
- 反向变体：把白名单资源名拼进路径再用 `..` 归一化（如 `/.css/../admin/xx`）属同根因的另一族。
- 关联：[[web-generic-auth-newbeemall-semicolon-admin-bypass]]（getRequestURI + startsWith 前缀判断的同族绕过）；[[web-generic-auth-oa-jsf-sessionfilter-loginjsf-semicolon-bypass]]（子串匹配 login.jsf + `;login.jsf`）；[[web-generic-auth-whir-ezoffice-characterencoding-filter-bypass]]（按最后一个点取后缀导致 `.jsp;.js` 跳过鉴权）；[[web-generic-auth-403-resource-suffix-path-dictionary-bypass]]（静态后缀/分号字典化探测）。
- 边界：若过滤器改用 `getServletPath()`（已剥离 `;` 参数）或先规范化再判断，或容器/前置代理拒绝 `;`，绕过失效。

## 检测与防御

- 修复：不要在 `getRequestURI()` 原始串上截取扩展名/文件名做白名单；对路径先 URL 解码、剥离 `;` 路径参数、消除 `..`、折叠 `//`，再做精确匹配或改用框架路由匹配器（Spring Security MvcRequestMatcher 等）。
- 静态资源放行应基于“规范化路径 + 真实静态目录 + 文件存在性”，而不是请求串后缀。
- 检测特征：请求路径出现 `;` 加静态后缀（`;.png`、`;.css`）、且路由段本身不是静态文件；同一接口正常请求 302 登录页而变体请求 200 返回业务数据；未登录会话命中业务 JSON 接口。
- 加固：反向代理/WAF 层拒绝含 `;`、`%3b`、`..` 的异常路径；登录过滤器覆盖所有动态接口并在各 Servlet 内做二次角色校验。
