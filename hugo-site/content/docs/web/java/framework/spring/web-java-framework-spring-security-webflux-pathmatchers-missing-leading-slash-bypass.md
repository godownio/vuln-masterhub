---
id: web-java-framework-spring-security-webflux-pathmatchers-missing-leading-slash-bypass
title: Spring Security WebFlux pathMatchers 缺前导斜杠：安全匹配器 PathPattern 匹配失败而 WebFlux 仍路由，鉴权规则整体失效（CVE-2023-34034）
type: scenario
domain: web
path: web/java/framework/spring
technique: webflux-pathmatchers-missing-leading-slash-auth-bypass
tags:
- java
- spring
- spring-security
- webflux
- auth-bypass
- path-pattern
- cve
cve:
- CVE-2023-34034
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1033
  verified_at: '2026-12-10T07:36:28+08:00'
  notes: 已对照原文核对；抽核图01/02/03/15/16/17与正文一致（public放行、admin需登录、admin/**缺斜杠后未认证返回hello admin、调试器path=/admin/hello match=false pattern=admin/** head=LiteralElement(admin)）；dedup_review成立：与antMatchers单星卡在框架(MVC vs WebFlux)、匹配器(AntPathMatcher vs PathPattern)、触发配置与PoC上均不同，非同链；原文未给版本区间，未设affected_versions正确
url: /docs/web/java/framework/spring/web-java-framework-spring-security-webflux-pathmatchers-missing-leading-slash-bypass/
draft: false
kb_aliases:
- CVE-2023-34034
- pathMatchers("admin/**") 绕过
- WebFlux 权限绕过
- 前导斜杠 path pattern
- PathPatternParserServerWebExchangeMatcher
- initFullPathPattern
---

## 一句话结论

WebFlux 的 Spring Security 配置写成 `pathMatchers("admin/**")`（没有前导 `/`）时，安全匹配器 `PathPatternParserServerWebExchangeMatcher` 用该字符串原样构造 `PathPattern`，其 head 是字面量 `admin`，而请求的 `pathWithinApplication` 以 `/` 开头，`matches()` 返回 false；于是 `/admin/**` 的鉴权规则完全不生效，请求落入后面的 `anyExchange().permitAll()`，但 WebFlux 的 `RequestMappingHandlerMapping` 会经 `initFullPathPattern` 给 pattern 自动补 `/`，控制器仍映射 `/admin/hello` —— 未认证即可访问 admin 接口。

## 原理

- **两套路径解析、两种归一化**：
  - Spring Security 侧：`PathPatternParserServerWebExchangeMatcher.matches()` 取 `request.getPath().pathWithinApplication()`，再用配置字符串构造的 `PathPattern.matches(path)` 判断。pattern 配置为 `admin/**` 时，`PathPattern` 的第一个元素是 `LiteralElement("admin")`，而请求路径第一个元素是分隔符 `/`，匹配在起点即失败（原文调试器：`path=/admin/hello, pattern="admin/**", match:false`）。
  - WebFlux 侧：`RequestMappingHandlerMapping` 初始化时 `createRequestMappingInfo` → `PatternsRequestCondition.parse()` → `parser.initFullPathPattern(pattern)`，其中 `StringUtils.hasLength(pattern) && !pattern.startsWith("/") ? "/" + pattern : pattern` 会给缺失的 pattern 自动补 `/`，所以 `@RequestMapping("admin")`/`admin/hello` 仍能正常映射。
- **规则失效而非单条路径放行**：安全匹配器返回 `notMatch` 后，`pathMatchers("admin/**").hasRole("ADMIN")` 这条授权规则被跳过，请求继续走后面的 `anyExchange().permitAll()`，表现为整个 admin 区域未授权可访问；这与“只绕过某条路径”不同，是守卫整体没挂上。
- **与正确写法的差异**：`pathMatchers("/admin/**")` 的 `PathPattern` 以分隔符开头，能匹配 `/admin/hello` 并进入权限校验；作者对比了两种配置的调试结果（前者 match:true 并进入 matchAndExtract，后者 match:false）。
- **CVE 归属**：该“pattern 不以 / 开头导致 WebFlux 鉴权绕过”的问题对应 CVE-2023-34034（原文环境搭建引用的分析文章即该 CVE）。

## 触发条件

- 应用为 Spring WebFlux + Spring Security（`@EnableWebFluxSecurity`）。
- `authorizeExchange().pathMatchers(...)` 中的 pattern 不以 `/` 开头（如 `admin/**`），且该规则是保护目标路径的唯一规则。
- 后续规则为 `anyExchange().permitAll()`（或不会拦截该请求的规则）。
- 受影响 Spring Security 版本（以官方 CVE-2023-34034 公告为准；原文未在文中标注具体版本区间）。

## 利用步骤

1. 识别目标为 WebFlux 应用、管理路径为 `/admin/...`。
2. 未认证直接请求受保护路径，例如 `GET /admin/hello`。
3. 若返回管理内容（而非登录页/401/403），说明安全匹配器未命中而路由命中，鉴权规则失效。
4. 对其它配置为无前导斜杠的 `pathMatchers` 路径重复测试；这类配置下所有同规则路径都会放行。

## PoC

脆弱配置：

```java
http.authorizeExchange()
    .pathMatchers("admin/**").hasRole("ADMIN")   // 缺少前导斜杠
    .and()
    .authorizeExchange()
    .anyExchange().permitAll();
```

正确配置（对照）：

```java
.pathMatchers("/admin/**").hasRole("ADMIN")
```

未认证请求：

```http
GET /admin/hello HTTP/1.1
Host: target
```

脆弱配置返回 `hello admin!`（未登录）；正确配置返回登录页。

## 变体与关联

- 同属“框架两套路径解析不一致”的绕过：[[cve-2024-38821-spring-security-webflux-static-resource-double-slash-bypass]]（双斜杠/点段使安全匹配器与资源处理不一致）、[[web-java-framework-spring-security-regexmatchers-crlf-path-bypass]]（CVE-2022-22978，regexMatchers 遇 %0d 不匹配而 MVC 仍路由）、[[web-java-framework-spring-security-antmatcher-single-star-path-bypass]]（antMatchers 通配符层数不足，深层路径落入 permitAll）。
- 关联 CVE：CVE-2023-34034（本卡）；原文另引用同作者对正确/错误 pattern 的调试过程作为证据。

## 检测与防御

- 检测：审计 WebFlux 安全配置中所有 `pathMatchers(...)` 字符串是否以 `/` 开头；对受保护路径做未认证访问测试（期望 401/403/登录跳转）；日志中 `PathPatternParserServerWebExchangeMatcher` 的 debug 匹配记录出现 `match:false` 但请求仍返回业务数据。
- 防御：所有 security pattern 强制以 `/` 开头（CI/单测校验）；升级到修复 CVE-2023-34034 的 Spring Security 版本；避免把 `permitAll()` 作为兜底、改用 `denyAll()` 或显式白名单；对鉴权规则做集成测试，确保未认证请求不会 200 返回受保护资源。
