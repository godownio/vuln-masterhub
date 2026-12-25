---
id: web-java-framework-spring-boot-1-5-suffix-pattern-match-cas-filter-auth-bypass
title: Spring Boot 1.x useSuffixPatternMatch + CAS AuthenticationFilter 注册 /admin/*：/admin. 后缀变体跳过 CAS 过滤器仍路由到 /admin
type: scenario
domain: web
path: web/java/framework/spring
technique: suffix-pattern-match-cas-filter-bypass
tags:
- java
- spring
- spring-boot
- cas-client
- auth-bypass
- suffix-pattern
- version-specific
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
affected_versions: Spring Boot 1.x（原文实测 1.5.9.RELEASE）
verification:
  verified_by: verifier-V910
  verified_at: '2026-11-17T15:27:11+08:00'
  notes: 已对照原文全文与10张图核对：图06 /admin 与 /admin/ 均 302 到 CAS 登录；图07 /admin%2f 400；图08 /aa/../admin --path-as-is 302；图09 /admin. 200 hello admin；图10 PatternsRequestCondition#getMatchingPattern 显示 useSuffixPatternMatch=true、pattern=/admin、lookupPath=/admin.、经 pattern+.* 命中。原文明确低版本 Spring Boot（本地 1.5.9.RELEASE）且 1.x 默认 useSuffixPatternMatch=true，affected_versions 与原文一致。已修正两处：① /admin/* 前缀映射表述改为按 /admin 路径段映射并以原文 /admin、/admin/ 均 302 为据；② 删除原步骤4“对 /admin/api 同理访问”的错误说法（/admin/api. 仍以 /admin/ 开头会被过滤器 302）。dedup_review 成立：与既有 Spring Security antMatchers 卡共用 Spring MVC 后缀匹配 sink，但被绕过的安全层/组件不同（Servlet filter URL 映射 vs Spring Security 授权规则），非同一条链；既有卡未反向添加链接，属小瑕疵。未复跑靶场/PoC。
url: /docs/web/java/framework/spring/web-java-framework-spring-boot-1-5-suffix-pattern-match-cas-filter-auth-bypass/
draft: false
kb_aliases:
- /admin. 绕过 CAS
- CAS filter urlPatterns 后缀绕过
- cas-client-autoconfig-support 后缀匹配
- Spring Boot 1.5.9 认证绕过
- 点号后缀跳过 Filter
---

## 一句话结论

Spring Boot 1.x 中 `useSuffixPatternMatch` 默认为 true，Spring MVC 会把 `/admin.` 当作 `/admin` 的后缀匹配路由；而 CAS client 的 `AuthenticationFilter` 通过 `addUrlPatterns(new String[]{"/admin/*"})` 注册时，Servlet 前缀匹配不覆盖 `/admin.`，于是请求绕过 CAS 认证却仍被路由到后台接口。

## 原理

- 认证侧：CAS filter 以 `/admin/*` 注册（原文用 `cas-client-autoconfig-support` 的 `configureAuthenticationFilter` + `FilterRegistrationBean.addUrlPatterns`）。`/admin/*` 按 `/admin` 路径段做前缀映射（原文 `/admin`、`/admin/` 均被过滤器 302），而 `/admin.` 的末段是带点的 `admin.`，不属于 `/admin` 段下的子路径，不命中该映射，`AuthenticationFilter` 不会执行。
- 路由侧：Spring MVC 旧版 `RequestMappingHandlerMapping` 默认 `useSuffixPatternMatch=true`。断点位于 `org.springframework.web.servlet.mvc.condition.PatternsRequestCondition#getMatchingPattern`：当映射 pattern 为 `/admin`（不含点）时，会额外用 `pattern + ".*"`（即 `/admin.*`）去匹配请求路径，`/admin.` 命中，于是把请求交给 `@RequestMapping("/admin")` 的处理器。
- 两套匹配器对同一请求给出不同结论：过滤器认为"不是受保护路径"，MVC 认为"是 /admin 的变体"。请求因此跳过 CAS 登录直接执行管理员逻辑。
- 该手法依赖版本：原文环境为 Spring Boot 1.5.9.RELEASE（低版本 1.x），`useSuffixPatternMatch` 默认开；Spring Boot 2.x 默认关闭。

## 触发条件

- Spring Boot 1.x（原文实测 1.5.9.RELEASE），`useSuffixPatternMatch` 未被显式关闭。
- 认证组件（CAS client 或任何 Servlet Filter）通过 URL pattern 精确/前缀注册（如 `/admin/*`、`/admin`），没有覆盖整个应用。
- 控制器映射为不带点的路径（如 `@RequestMapping("/admin")`），且按路径语义保护。

## 利用步骤

1. 确认版本为 Spring Boot 1.x（报错页、依赖、actuator）。
2. 正常访问 `/admin`、`/admin/`，均 302 到 CAS 登录页，证明过滤器生效；`/admin%2f` 等编码变体实测 400。
3. 请求 `/admin.`（或 `/admin.任意串`），返回管理员内容（原文 `hello admin`）即绕过。
4. 仅根级单段路径可用此类变体：`/admin/api` 这类子路由加后缀成 `/admin/api.` 仍以 `/admin/` 开头，会被过滤器捕获 302；`@RequestMapping("/admin")` 这类单段路由才能靠 `/admin.` 绕过。

## PoC

```http
GET /admin HTTP/1.1
Host: target
# 302 Location: https://<cas>/cas/login?service=...
# （/admin/ 同样 302）

GET /admin. HTTP/1.1
Host: target
# 200 hello admin —— CAS filter 未命中 /admin.*，Spring MVC 后缀匹配路由到 /admin
```

## 变体与关联

- 失败变体（原文实测）：`/admin/` 仍被 `/admin/*` 捕获 302；`/aa/../admin --path-as-is` 302；`/admin%2f` 400。
- 与 Spring Security 版本的同原语卡片对比：[[web-java-framework-spring-boot-1-5-suffix-pattern-match-auth-bypass]] 绕过的是 `antMatchers("/admin/**")` 授权规则；本卡绕过的是 Servlet Filter（CAS 认证）的 URL pattern，认证层组件与配置不同，但共用 Spring MVC 后缀匹配这一 sink。
- 同篇文章的 CAS 白名单绕过：[[web-generic-auth-cas-client-ignorepattern-raw-url-bypass]]。

## 检测与防御

- 检测：受保护路由出现带点号后缀的 200 响应；`/admin.xxx` 与 `/admin` 的状态码差异；CAS 过滤器日志中缺失对应请求记录。
- 防御：升级 Spring Boot 2.x；或显式 `mapping.setUseSuffixPatternMatch(false)`；认证过滤器尽量注册为 `/*` 并在业务层按规范化路径放行；安全/认证路径匹配与 MVC 路由使用同一套 matcher。
