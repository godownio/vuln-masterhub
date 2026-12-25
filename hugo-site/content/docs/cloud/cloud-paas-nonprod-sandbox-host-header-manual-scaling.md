---
id: cloud-paas-nonprod-sandbox-host-header-manual-scaling
title: 云 PaaS 非生产沙箱环境访问：上传手动缩放版本后，向平台前端域名发请求并把 Host 头改为 <project>.prom-<qa|nightly>.sandbox.<域名> 进入 staging/测试环境（内部 API 在此可达）
type: scenario
domain: cloud
path: cloud
technique: paas-nonprod-sandbox-host-header-manual-scaling
tags:
- cloud
- paas
- host-header
- sandbox
- staging
- bugbounty
- recon
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1458
  verified_at: '2026-12-21T06:06:41+08:00'
  notes: 已对照原文核对：manual scaling 版本上传（否则 403）、Host 改为 <project>.prom-<qa|nightly>.sandbox.<域名> 进非生产环境、内部 API 在此可达、事后统一 429 拦截，均与原文一致；平台域名已用占位符匿名化。
url: /docs/cloud/cloud-paas-nonprod-sandbox-host-header-manual-scaling/
draft: false
kb_aliases:
- prom-qa sandbox 环境
- 非生产环境 Host 头访问
- staging 环境 沙箱 访问
- manual scaling 403
- 云平台 QA nightly 环境
- sandbox 子域 Host 改写
---

## 一句话结论

同一云 PaaS 应用在生产之外还有 staging（qa）与测试（nightly）两套非生产部署环境：上传一个手动缩放（manual scaling）版本后，向平台前端域名发请求并把 `Host` 头改成 `<project>.prom-<qa|nightly>.sandbox.<平台域名>`，就能落到该项目的非生产实例——原文在那里能直接调 `stubby.Send`、`app_config_service` 等内部 API，而生产环境调不到。

## 原理

- 平台按 Host 名把应用请求路由到不同部署环境：生产用 `<project>.<app-domain>`；非生产用带 `prom-` 前缀与 `sandbox.` 的 Host：`<project>.prom-qa.sandbox.<domain>`（staging）、`<project>.prom-nightly.sandbox.<domain>`（test）。
- 平台公共前端域名负责对这类 Host 做转发；普通用户只知道生产 Host，改 Host 就能触达非生产实例。
- 前提：版本必须用手动缩放（manual scaling）类型上传，否则访问该环境直接 403 Forbidden（原文实测）。
- 非生产环境的安全边界比生产松：内部 RPC/配置 API 在此可调（原文的 stubby.Send、app_config_service 利用即在此完成）。
- 平台后来修复：访问非生产托管环境统一返回 429 Too Many Requests 错误页。

## 触发条件

- 攻击者已在目标平台上有一个应用项目（可上传版本）。
- 能上传手动缩放（manual scaling）类型的版本。
- 平台前端按 Host 路由沙箱子域且未对租户限制（修复前）。

## 利用步骤

1. 上传一个 manual scaling 类型的应用版本（非 manual 访问该环境会 403）。
2. 向平台前端域名发请求，`Host: <project>.prom-qa.sandbox.<平台域名>`（staging）或 `prom-nightly`（测试）。
3. 用响应确认已命中非生产实例（常能看到更详细的内部错误/行为差异）。
4. 在该 Host 上调用内部 API（见关联卡）。

## PoC

```http
GET / HTTP/1.1
Host: <project>.prom-qa.sandbox.<platform-domain>
```

（nightly 测试环境把 `qa` 换成 `nightly`；`<project>` 为应用项目名。）

## 变体与关联

- 关联：[[cloud-paas-rpc-apihost-grpc-stubby-generic-call-hidden-method-oracle]]、[[cloud-paas-remote-api-rpc-http-security-ticket-internal-call]]。
- 关联已有：[[cloud-deployment-manager-dogfood-proto-http-gslb-internal-ssrf]]（云 API 的 staging/dogfood 环境暴露面思路）。
- 边界：平台修复后（429）不可达；生产 Host 不会路由到该环境；非 manual 缩放版本直接 403。

## 检测与防御

- 平台侧：沙箱 Host 仅允许平台内部来源访问（网络 ACL/鉴权），或按租户禁用；记录 Host 头为 sandbox 域名的外部请求。
- 检测：向平台前端发 Host 为 `.sandbox.` 子域的请求；同一来源同时探测 prom-qa/prom-nightly。
- 审计：定期排查非生产环境对外可达性。
