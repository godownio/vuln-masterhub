---
id: web-generic-auth-cas-client-ignorepattern-raw-url-bypass
title: jasig cas-client AuthenticationFilter ignorePattern 用原始 URL 子串匹配：/api/guest/../../api/admin 与 /api/admin?a=/api/guest 绕过 CAS 登录
type: scenario
domain: web
path: web/generic/auth
technique: cas-client-ignorepattern-raw-url-bypass
tags:
- java
- cas-client
- auth-bypass
- filter
- whitelist
- path-traversal
- uri-normalization
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V910
  verified_at: '2026-11-17T15:27:08+08:00'
  notes: 已对照原文全文与10张图核对：图01 /api/guest 200、/api/admin 302 到 CAS；图02 两条 curl（/api/guest/../../api/admin 与 /api/admin?a=/api/guest，--path-as-is）均返回 hello admin；图03 isRequestUrlExcluded 取 getRequestURL() 后拼接查询串交给 matches；图04/05 ignoreUrlPatternType 默认 REGEX（Matcher#find 子串匹配）及 CONTAINS/EXACT/FULL_REGEX 说明。原理、配置、PoC 与原文一致；原文未给受影响版本，未设 affected_versions；dedup top 候选（tmall/HugeGraph/华夏ERP/大华等）为不同组件的过滤器白名单绕过，非同一条链。未复跑靶场/PoC。
url: /docs/web/generic/auth/web-generic-auth-cas-client-ignorepattern-raw-url-bypass/
draft: false
kb_aliases:
- cas-client ignorePattern 绕过
- CAS AuthenticationFilter 未授权
- ignoreUrlPatternType REGEX 绕过
- cas-client-autoconfig-support 绕过
- CAS 白名单路径穿越绕过
---

## 一句话结论

jasig `cas-client` 的 `AuthenticationFilter` 在做白名单判断时，用 `request.getRequestURL()` 拼上查询串得到**未规范化的原始 URL**，再交给默认的 REGEX（`Matcher#find()` 子串匹配）或 CONTAINS 策略匹配 `ignorePattern`；只要原始 URL 任意位置出现放行片段即跳过 CAS 认证，而容器随后把 `../` 规范化并路由到受保护接口——`/api/guest/../../api/admin`、`/api/admin?a=/api/guest` 均可在未登录状态访问 `/api/admin`。

## 原理

- `AuthenticationFilter.isRequestUrlExcluded()` 的逻辑（原文源码截图）：
  ```java
  StringBuffer urlBuffer = request.getRequestURL();   // 原始 URL，Tomcat 尚未做 ../ 规范化
  if (request.getQueryString() != null) {
      urlBuffer.append("?").append(request.getQueryString());
  }
  return ignoreUrlPatternMatcherStrategyClass.matches(urlBuffer.toString());
  ```
  匹配串 = 原始路径 + `?` + 查询串。`getRequestURL()` 返回客户端发来的原始请求目标，`..`、`.` 等不会被预先消解；查询串也被拼进来参与匹配。
- `ignoreUrlPatternType` 默认是 `REGEX`（官方文档：`Matcher#find()`，即**子串搜索、无隐式锚定**）；另有 `CONTAINS`（`String#contains`）行为更宽松。因此 `ignorePattern=/api/guest` 只要求 URL 中出现 `/api/guest` 子串，而不是路径等于该值。
- 过滤器放行后请求继续进入容器：Tomcat 在 Servlet 映射阶段对 `/api/guest/../../api/admin` 做跨目录消解得到 `/api/admin`，命中需要 CAS 登录的后台路由。过滤器看到的是"未规范化+带查询串"的串，路由看到的是"规范化后"的路径，两套语义不一致造成绕过。
- 同理 `?` 之后的内容也参与匹配：`/api/admin?a=/api/guest` 被过滤器视为白名单命中，但路由按 `/api/admin` 处理。
- 封装 cas-client 的第三方库同样受影响：Unicon 的 `cas-client-autoconfig-support`（常见于 Spring Boot）配置 `cas.ignorePattern=/api/guest` 时行为一致。

## 触发条件

- 使用 jasig cas-client 的 `AuthenticationFilter`（web.xml 或 `cas-client-autoconfig-support` 集成），并配置了 `ignorePattern`。
- `ignoreUrlPatternType` 为默认 `REGEX` 或 `CONTAINS`，且模式字符串未做首尾锚定（如写成 `^/api/guest$` 才安全）。
- 容器先放行、后对 `..`/查询串做规范化路由（Tomcat 默认即如此）。

## 利用步骤

1. 确认 CAS 保护存在：访问公共页与后台接口，后台接口 302 到 CAS 登录页（`Location: https://<cas>/cas/login?service=...`）。
2. 用 `curl --path-as-is` 发送带穿越的路径：`/api/guest/../../api/admin`。
3. 或把白名单片段塞进查询串：`/api/admin?a=/api/guest`。
4. 返回后台内容（原文为 `hello admin`）即绕过成功，未携带任何 CAS ticket/会话。

## PoC

```bash
# 正常访问受保护接口：302 到 CAS 登录
curl -v http://target:8888/api/admin

# 绕过 1：路径穿越（必须 --path-as-is，避免客户端先规范化）
curl 'http://target:8888/api/guest/../../api/admin' --path-as-is

# 绕过 2：查询串携带白名单片段
curl 'http://target:8888/api/admin?a=/api/guest' --path-as-is
```

## 变体与关联

- 修复形态对比：`ignorePattern=^/api/guest$`（REGEX 锚定）或改用 `FULL_REGEX`；`ignoreUrlPatternType=EXACT` 用 `equals` 也是安全选择。
- 同根因（原始 URL/字符串前缀判断与路由规范化语义不一致）：[[web-generic-auth-interceptor-login-prefix-dotdot-bypass]]、[[web-generic-auth-jeewms-authinterceptor-whitelist-regex-contains-bypass]]。
- 同类过滤器路径白名单问题：[[web-java-component-dahua-publishing-userauthenticationfilter-path-whitelist-bypass]]。
- 同篇文章的另一种 CAS 过滤器绕过：CAS filter 只注册 `/admin/*` 时被 Spring Boot 1.x 后缀匹配绕过，见 [[web-java-framework-spring-boot-1-5-suffix-pattern-match-cas-filter-auth-bypass]]。

## 检测与防御

- 检测：日志中出现含 `../`、`.` 段或把白名单路径放进查询串的请求却返回 200；对需要 CAS 保护的路径出现无 ticket 的直访。
- 防御：`ignorePattern` 必须首尾锚定（REGEX 用 `^...$` 或 FULL_REGEX），禁用 CONTAINS；对 `requestURI` 先规范化再做白名单判断；在容器/WAF 层拒绝含 `..` 的原始请求；升级并使用维护中的 cas-client 版本。
