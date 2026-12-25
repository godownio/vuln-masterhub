---
id: cloud-paas-remote-api-rpc-http-security-ticket-internal-call
title: 云 PaaS 沙箱内直调内部 Remote API：向 link-local 169.254.169.253:10001/rpc_http 发 PB 消息，request_id 填反射取到的 security ticket，可调 app_identity_service 等内部服务换 OAuth token
type: scenario
domain: cloud
path: cloud
technique: paas-sandbox-internal-remote-api-rpc-http-security-ticket
tags:
- cloud
- paas
- sandbox
- internal-api
- protobuf
- rpc
- oauth
- bugbounty
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1458
  verified_at: '2026-12-21T06:06:25+08:00'
  notes: 已对照原文及 3 张截图核对：rpc_http 端点 169.254.169.253:10001、apphosting.ext.remote_api.Request 四字段、ApiProxy 反射 getSecurityTicket 取 request_id、app_identity_service GetAccessTokenRequest 换 OAuth token，均与原文一致；头名已按 X-<vendor>-RPC-Service-* 占位匿名化，卡内无原厂商/平台名。
url: /docs/cloud/cloud-paas-remote-api-rpc-http-security-ticket-internal-call/
draft: false
kb_aliases:
- 内部 Remote API 端点
- rpc_http 内部端点
- security ticket 反射获取
- ApiProxy getSecurityTicket
- apphosting.ext.remote_api.Request
- PaaS 沙箱内部 API 调用
- 云运行时 内部 API 端点
---

## 一句话结论

在云 PaaS 的托管运行时（Java 8）里，应用代码可以像平台自身一样调用内部 Remote API：向 link-local 地址的 `http://169.254.169.253:10001/rpc_http` POST 一个 `apphosting.ext.remote_api.Request` PB（二进制线路层编码，字段 service_name / method / request / request_id），其中 `request_id` 就是随每个请求下发、可用 Java 反射取出的 security ticket；把 `service_name`/`method` 指向内部服务（如 `app_identity_service` 的 `GetAccessTokenRequest`），就能换取任意 scope 的 OAuth token。

## 原理

- 托管运行时里平台自身的能力（写日志、取 OAuth token 等）不在应用库内实现，而是由运行时向本机 link-local 的内部 HTTP 端点发 RPC：`POST http://169.254.169.253:10001/rpc_http`，带 `X-<vendor>-RPC-Service-Endpoint: <platform>-apis`、`X-<vendor>-RPC-Service-Method: /VMRemoteAPI.CallRemoteAPI` 与 `Content-Type: application/octet-stream`。
- 载荷是 `apphosting.ext.remote_api.Request` 的 Protocol Buffer 消息（二进制线路层格式）：`service_name`（要调的内部 API）、`method`（API 方法）、`request`（内层 PB 请求的字节）、`request_id`（security ticket，虽然标为 optional 但必填，用于鉴权）。
- security ticket 是平台随每个应用请求下发给运行时的安全票据；Java 8 运行时可从 `ApiProxy.getCurrentEnvironment()` 对象上反射 `getSecurityTicket()` 拿到它。
- 只要能在沙箱里跑代码，就能拼出同样的请求：ticket 填进 request_id，service_name/method 换成想调的内部服务；响应是 PB 回复或错误消息。
- 原文示例：`service_name="app_identity_service"`、`method="GetAccessTokenRequest"`，内层 `apphosting.GetAccessTokenRequest{scope=[...]}` → 返回 `apphosting.GetAccessTokenResponse`，含应用服务账号的 OAuth token（原文用测试 scope `xapi.zoo` 验证）。
- 原文据此推断平台自身管理站点的内部操作走的也是这套 RPC；同一 link-local 主机还开有 gRPC 内部服务（见关联卡）。

## 触发条件

- 能向云 PaaS 托管运行时部署并运行自定义代码（应用/版本）。
- 运行时能访问 link-local `169.254.169.253` 上的内部 rpc_http 端点（原文为 Java 8 标准运行时）。
- 能从运行环境取到当次请求的 security ticket（Java 8 下可反射 `getSecurityTicket`）。
- 知道或能猜出内部 service_name 与 method（可从运行时二进制、PB 定义中挖掘，见关联卡）。

## 利用步骤

1. 观察响应头（如 `X-Cloud-Trace-Context`）确认目标跑在该托管平台上。
2. 在应用代码里取 security ticket：

```java
import java.lang.reflect.Method;
// ApiProxy 为该运行时内置的 API 代理类
Method m = ApiProxy.getCurrentEnvironment().getClass().getDeclaredMethod("getSecurityTicket");
m.setAccessible(true);
String ticket = (String) m.invoke(ApiProxy.getCurrentEnvironment());
```

3. 组内层请求 PB，例如 `apphosting.GetAccessTokenRequest{scope: ["<scope>"]}`。
4. 把内层 PB 字节填进 `apphosting.ext.remote_api.Request{service_name:"app_identity_service", method:"GetAccessTokenRequest", request:<bytes>, request_id:<ticket>}`，按上文三条头 POST 到 `http://169.254.169.253:10001/rpc_http`。
5. 把响应解成 `apphosting.GetAccessTokenResponse`，取 access token。

## PoC

```http
POST /rpc_http HTTP/1.1
Host: 169.254.169.253:10001
X-<vendor>-RPC-Service-Endpoint: <platform>-apis
X-<vendor>-RPC-Service-Method: /VMRemoteAPI.CallRemoteAPI
Content-Type: application/octet-stream
Content-Length: <LENGTH>

<apphosting.ext.remote_api.Request 二进制 PB：service_name / method / request / request_id=security ticket>
```

## 变体与关联

- 关联：[[cloud-paas-rpc-apihost-grpc-stubby-generic-call-hidden-method-oracle]]（同一 link-local 上的 gRPC APIHost 内部服务与 stubby 泛调用）、[[cloud-paas-jvm-argv-capture-init-array-internal-api-list]]（从启动参数拿内部服务名单）、[[cloud-paas-nonprod-sandbox-host-header-manual-scaling]]（非生产环境里内部 API 限制更松）、[[cloud-paas-readonly-sandbox-tmp-exec-uploaded-binary]]（在沙箱里跑 nmap / 自写 gRPC 客户端）。
- 关联已有：[[cloud-metadata-gcp-service-account-token-setcommoninstancemetadata-ssh-key]]（同为"从沙箱内换凭据"，那条走元数据 HTTP API；本卡走平台 Remote API 端点）。
- 边界：需要运行时开放该内部端点与 ticket 获取路径；平台收紧内部端点访问（原文后来非生产环境访问被 429 拦截）即失效；非 Java 运行时取 ticket 的路径需另找。

## 检测与防御

- 平台侧：对运行时到内部 RPC 端点的调用做 service/method 白名单（只放行运行时必需项）；security ticket 短时化、绑定方法与请求；避免应用层能拿到可复用的 ticket。
- 检测：沙箱进程向 `169.254.169.253:10001` 大量 POST `/rpc_http`（尤其 service_name 非 logservice 等常规项、或 request 涉及 token/配置）；Java 反射调用 `getSecurityTicket`；异常 scope 的 OAuth token 签发。
- 审计：核对 token 签发日志里非默认 scope 的请求来源。
