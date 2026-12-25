---
id: web-java-framework-spring-actuator-trace-cookie-jwt-replay
title: Spring Boot Actuator /trace 未授权读取请求跟踪：提取响应 Set-Cookie/Authorization 中的会话 Cookie 与 JWT 重放登录后台
type: scenario
domain: web
path: web/java/framework/spring
technique: spring-actuator-trace-session-token-replay
tags:
- java
- spring-boot
- actuator
- trace
- httptrace
- information-disclosure
- cookie
- jwt
- session-hijack
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-17'
verification:
  verified_by: verifier-V882
  verified_at: '2026-11-17T00:41:48+08:00'
  notes: 已对照9706原文与19张图核对：图04 ffuf 枚举出 trace 等端点；图08 FeHelper 中 /trace 响应 JSON 与卡内 PoC 逐字段一致（timestamp 1628423873224、POST /jolokia、host xxx:6363、Set-Cookie SESSIONID=6e5c316a-0b34-4c09-8539-c64c64c1690d; Max-Age=1800; Expires=Sun, 08-Aug-2021 12:27:53 GMT; X-Application-Context apppushserver:alitest:6363、status 200），原文明确 trace 可能含有效用户/管理员 cookie 与 jwt token、需按请求资源与时间筛选未鉴权/过期记录，卡内一致；env/jolokia/heapdump 的脱敏与二层加密、JDK 1.8.0_241、redis 口令端口模板、AK/SK 云主机接管等 skipped 项核对合理。dedup：库内无 trace/httptrace 卡，最高相关为 env 卡 cos 0.90 related，判 new 成立。原文未给 Spring Boot 受影响版本（端点暴露配置问题），未设 affected_versions 正确。未验证点：未实测重放；卡内 PoC JSON 为按图08记录整理的示例。
url: /docs/web/java/framework/spring/web-java-framework-spring-actuator-trace-cookie-jwt-replay/
draft: false
kb_aliases:
- Actuator trace 泄露 Cookie
- /trace 获取 session
- httptrace 泄露 JWT
- Actuator 请求跟踪凭据
---

## 一句话结论

Spring Boot Actuator 1.x 的 `/trace`（2.x 的 `/actuator/httptrace`）未授权暴露时，会返回最近若干 HTTP 请求的跟踪记录，其中包含请求头与响应头；若近期有已登录用户/管理员的请求被记录，可直接从响应 `Set-Cookie`（如 `SESSIONID`、`JSESSIONID`）或请求 `Authorization` 头中提取会话 Cookie/JWT，在有效期内重放即登录后台。

## 原理

- Actuator 的 trace/httptrace 端点用于记录最近 N 条 HTTP 请求-响应摘要（时间戳、method、path、headers、status、耗时），默认包含请求与响应头。
- 这些头里常带有认证信息：服务端下发的 `Set-Cookie: SESSIONID=...`、`JSESSIONID=...`，以及客户端提交的 `Authorization: Bearer <JWT>`、自定义 token 头；若应用使用 Cookie/JWT 会话，拿到即可冒用身份。
- 端点默认无鉴权要求（是否暴露取决于 `management.endpoints.web.exposure.include`），Spring Boot 1.x 默认暴露较多端点，路径为 `/trace`；2.x 统一以 `/actuator` 为前缀，对应 `httptrace`（后续版本移除/替换）。
- 可用性判断：trace 里同时记录未登录请求（如登录页、静态资源），需要按 `path`（是否为登录后接口）与时间（是否过期）筛选；过旧的 Cookie 可能已失效。

## 触发条件

- 目标为 Spring Boot 应用且 Actuator trace/httptrace 端点可从外部未授权访问。
- 最近有已认证请求被记录（管理员访问后台、用户登录后的业务请求）。
- 提取到的 Cookie/JWT 仍在有效期，且未绑定来源 IP/设备指纹。

## 利用步骤

1. 探测端点：1.x 尝试 `/trace`，2.x 尝试 `/actuator/httptrace`；结合 `/env`、`/mappings` 或配置泄露确认 base-path 与是否暴露。
2. 请求端点获取 JSON 记录，过滤出目标后台路径的请求（如 `/admin/*`、`/login` 之后的业务接口）。
3. 从 `info.headers.response` 的 `Set-Cookie` 提取会话 Cookie，或从 `info.headers.request` 的 `Authorization` 提取 Bearer JWT。
4. 用浏览器/curl 携带该 Cookie/Token 访问后台接口，确认是否仍有效并登录。
5. 失效则等待新的已登录请求被记录后重试；成功后可进一步找后台功能 getshell。

## PoC

```http
GET /trace HTTP/1.1
Host: target:6363
```

```json
{
  "traces": [
    {
      "timestamp": 1628423873224,
      "info": {
        "method": "POST",
        "path": "/jolokia",
        "headers": {
          "request": { "host": "target:6363", "content-type": "application/json" },
          "response": { "Set-Cookie": "SESSIONID=6e5c316a-0b34-4c09-8539-c64c64c1690d; Max-Age=1800; Expires=...", "status": "200" }
        }
      }
    }
  ]
}
```

```bash
# 重放提取到的会话 Cookie
curl -b 'SESSIONID=6e5c316a-0b34-4c09-8539-c64c64c1690d' http://target:6363/admin/
```

## 变体与关联

- 变体：2.x `/actuator/httptrace`；部分版本支持 `management.trace.http.include` 控制记录内容，若包含 Cookie/Authorization 才有凭据价值。
- 关联：[[web-java-framework-spring-actuator-env-config-backup-path]]（env 配置泄露）、[[web-java-framework-spring-actuator-heapdump-credential-leak]]（heapdump 取凭据）、[[web-java-framework-spring-actuator-jolokia-getproperty-config-disclosure]]（getProperty 取明文配置）；三者与本卡同属 Actuator 未授权凭据面。
- 边界：端点被鉴权/关闭、记录不含敏感头、Cookie 已过期或绑定 IP 时失效。

## 检测与防御

- 检测：外部访问 `/trace`、`/actuator/httptrace` 及 `traces`/`info.headers` 响应；随后同一 Cookie 从不同 IP 重放。
- 防御：生产环境不暴露 trace/httptrace；`management.endpoints.web.exposure.include` 最小化并加认证/网络 ACL；`management.trace.http.include` 不记录 Cookie/Authorization；会话令牌绑定来源与短有效期、启用 MFA。
