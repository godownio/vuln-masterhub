---
id: cloud-paas-rpc-apihost-grpc-stubby-generic-call-hidden-method-oracle
title: 云 PaaS 内部 RPC 网关泛调用：gRPC APIHost 下调 stubby.GetStubId / stubby.Send 调任意 /<SERVICE>.<METHOD>，ServerStatus.GetServices 枚举服务，缺可选 PB 字段的报错差异作隐藏方法 oracle
type: scenario
domain: cloud
path: cloud
technique: paas-internal-rpc-stubby-generic-call-hidden-method-oracle
tags:
- cloud
- paas
- rpc
- grpc
- protobuf
- internal-api
- stubby
- bugbounty
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1458
  verified_at: '2026-12-21T06:06:35+08:00'
  notes: 已对照原文核对：APIHost gRPC（169.254.169.253:4 端口）、stubby.GetStubId/ stubby.Send 泛调用、/ServerStatus.GetServices 枚举 rpc.ServiceList、缺可选字段 apphosting.APIRequest.pb 时 not-exist 与 incomplete request 报错差异、app_config_service ConfigApp/SetAdminConfig 及 FILE_<内部代码库>_ACCESS 均已匿名化，与原文一致。
url: /docs/cloud/cloud-paas-rpc-apihost-grpc-stubby-generic-call-hidden-method-oracle/
draft: false
kb_aliases:
- stubby.Send 泛调用
- stubby.GetStubId
- ServerStatus.GetServices 枚举
- 隐式 RPC 方法探测
- 错误差分 判断方法存在
- app_config_service ConfigApp
- APIHost gRPC 内部服务
---

## 一句话结论

在云 PaaS 的内部 RPC 网关（stubby）上：先用 `stubby.GetStubId`（`{"host": "<目标服务>"}`）换 `stub_id`，再用 `stubby.Send`（`{"stubby_method": "/<SERVICE>.<METHOD>", "stubby_request": "<PB>", "stub_id": "..."}`）调用任意内部服务方法；服务名单可用空请求打 `ServerStatus.GetServices` 拿 `rpc.ServiceList`；对隐藏方法，可用"缺省可选字段 `apphosting.APIRequest.pb` 时 `not-exist` 与 `incomplete request` 的报错差异"确认其存在。原文最终用这条链调 `app_config_service.ConfigApp` / `SetAdminConfig` 改内部配置。

## 原理

- 平台在 link-local 地址上除 HTTP Remote API 外还跑着一个 gRPC 服务（原文为 169.254.169.253 的 4 端口），实现 `apphosting.APIHost` API，PB 同时支持二进制与 JSON 两种编码（JSON 便于试错）。
- 通过 APIHost 可调到内部 RPC 基础结构 "stubby" 的泛化调用接口：`stubby.GetStubId` 为某 host 建 stub 并返回 `stub_id`；`stubby.Send` 用 stub_id 把任意 `/<SERVICE>.<METHOD>` 及 PB 字节转发过去。host 可写 `<host>:80`、内部服务域名，或内部 DNS 名 `blade:<service>`（形如内部服务名）。
- 服务枚举：`stubby_method="/ServerStatus.GetServices"`、空 `stubby_request` → 返回 `rpc.ServiceList`，列出目标支持的所有服务。
- 隐藏方法存在性 oracle：请求体缺省可选字段 `apphosting.APIRequest.pb`（原文说该字段标为 optional，但正常调用总设成空串或 `{}`）时，不存在的方法返回 `not-exist` 错误，存在但被隐藏的方法返回 `incomplete request` 错误；两类错误不同即可判定方法存在（原文以此确认 `stubby.Send` 存在）。
- 拿到泛调用后，可打内部配置 API：`app_config_service.ConfigApp`（请求 `apphosting.GlobalConfig`）与 `app_config_service.SetAdminConfig`（请求 `apphosting.SetAdminConfigRequest`）——可改邮件发件人、应用服务账号 ID、忽略配额、把应用设为 "SuperApp"、授予访问平台内部代码库文件的 `FILE_<内部代码库>_ACCESS` 权限。方法名线索来自 `apphosting/base/quotas.proto`（如 `APP_CONFIG_SERVICE_GET_APP_CONFIG` 常量）与 `appmaster.proto`；原文还看到 `basement` 等其它服务的方法。

## 触发条件

- 已能访问内部 RPC 网关（原文需进入非生产沙箱环境，生产环境不可达，见关联卡）。
- 有一份 PB 定义/服务名合集（从运行时二进制或 JAR 中提取）用于猜服务与方法名。
- 网关对 `APIHost` 的调用不做方法级鉴权（或鉴权只绑在 security ticket 上，沙箱内即可满足）。

## 利用步骤

1. 用 JSON PB 调 `stubby.GetStubId`：`{"host": "blade:<service>"}`（或 `<host>:80`、内部域名）→ 取 `stub_id`。
2. 空 `stubby_request` 调 `stubby_method="/ServerStatus.GetServices"` → 得 `rpc.ServiceList`。
3. 对候选方法做存在性判断：发不带 `apphosting.APIRequest.pb` 的请求，`not-exist` 说明不存在，`incomplete request` 说明存在。
4. 正常调 `stubby.Send`：填 `stubby_method="/<SERVICE>.<METHOD>"`、`stubby_request`=内层 PB、`stub_id`，解 `stubby_response` 里的 PB。
5. 例：`/app_config_service.GetAppConfig` 读配置；`/app_config_service.ConfigApp`、`/app_config_service.SetAdminConfig` 写配置。

## PoC

```json
// 1) 拿 stub_id
{ "host": "blade:<service>" }

// 2) 枚举服务（stubby_request 为空）
{ "stubby_method": "/ServerStatus.GetServices", "stubby_request": "", "stub_id": "<STUB_ID>" }

// 3) 泛调用
{
  "stubby_method": "/<SERVICE>.<METHOD>",
  "stubby_request": "<PB bytes>",
  "stub_id": "<STUB_ID>"
}
```

成功时响应为 `{"stubby_response": "<PB bytes>"}`。

## 变体与关联

- 关联：[[cloud-paas-remote-api-rpc-http-security-ticket-internal-call]]（HTTP rpc_http 版内部 API）、[[cloud-paas-jvm-argv-capture-init-array-internal-api-list]]（服务名单来源）、[[cloud-paas-nonprod-sandbox-host-header-manual-scaling]]（生产环境调不到、非生产沙箱才可调）。
- 关联已有：[[cloud-deployment-manager-dogfood-proto-http-gslb-internal-ssrf]]（另一条未公开内部 API 探测的云平台研究思路）。
- 边界：只在非生产沙箱（staging/测试）里可调；平台之后封锁非生产环境访问（429）即失效；方法名未知时只能靠 PB 定义与试错。

## 检测与防御

- 平台侧：内部 RPC 网关对沙箱调用做 service/method 白名单；不对租户开放 ServerStatus.GetServices 与泛化 Send；统一错误消息，消除 `not-exist` 与 `incomplete request` 差异；封锁非生产环境（原文的修复方式）。
- 检测：APIHost 调用里出现 `/ServerStatus.GetServices`、反复 not-exist/incomplete 试错；`stubby_method` 指向 app_config_service 等配置类服务。
- 审计：非生产环境访问日志与内部配置类 API 调用审计。
