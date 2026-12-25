---
id: cloud-deployment-manager-dogfood-proto-http-gslb-internal-ssrf
title: 云 API 未公开版本研究：dogfood 接口 + Proto over HTTP 枚举 googleOptions，借 Type Provider GSLB transport 打内部 SSRF
type: scenario
domain: cloud
path: cloud
technique: cloud-api-dogfood-version-protobuf-gslb-internal-ssrf
tags:
- cloud
- gcp
- deployment-manager
- protobuf
- proto-over-http
- api-research
- ssrf
- internal-network
- bugbounty
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V957
  verified_at: '2026-11-18T06:30:07+08:00'
  notes: 已对照译文全文与全部10图核对：图02 Methods列表泄露alpha/dogfood、图03/04 googleOptions(gslbTarget/transport等在dogfood基础类型上)、图05 POST /deploymentmanager/staging_dogfood/.../typeProviders 200(user=331656524293@cloudservices.gserviceaccount.com)、图06 JSON get、图07 Content-Type application/x-protobuf、图08 protoc --decode_raw字段号(1 name/3 operation/8 targetLink/11 SA/29 descriptorUrl)、图09 Google安全称RCE、图10 $31337奖励，均与卡片一致。判定：原文为公开真实VRP案例(2020-05-20已修复)，SSRF原语与内部API调用/内部错误回显均有实测证据，非半链；但原文未演示命令执行，卡片已如实写明'厂商按RCE定级、实质受限SSRF'，处理恰当。dedup仅自身、dup-scan无pair。无版本区间，未设versions。
url: /docs/cloud/cloud-deployment-manager-dogfood-proto-http-gslb-internal-ssrf/
draft: false
kb_aliases:
- Google Cloud Deployment Manager 内部 SSRF
- dogfood API 探测
- Proto over HTTP 枚举
- protoc --decode_raw 逆向
- googleOptions transport GSLB
- Type Provider 内部请求
---

## 一句话结论

云厂商 API 的未公开版本（alpha/dogfood）与未文档化字段可被外部使用者发现并滥用：在 Cloud Console 指标中拿到 `dogfood` 方法名后直接替换 URL 版本段访问，再用 `Content-Type: application/x-protobuf` 的 Proto over HTTP 响应配合 `protoc --decode_raw` 反推出未文档化的 protobuf 字段与枚举值，最终找到 Type Provider 的 `googleOptions.transport=GSLB` 与 `gslbTarget`；创建该 Type Provider 会让 Deployment Manager 以其服务账号身份向 Google 内网 GSLB 站点发起请求（SSRF），可读取内部错误信息并调用内部 API——厂商将此链按 RCE 定级并修复。

## 原理

- **未公开 API 版本暴露**：云 API 通常在 URL 里带版本段（`/deploymentmanager/<version>/...`）。在 Cloud Console 的 Metrics 筛选器的 `Methods` 下拉里能看到全部 RPC 方法名，其中既有已文档化的 `v2`/`v2beta`，也有 `cloud_config_frontend.proto.mixer.alpha.TypesService`、`...dogfood.CompositeTypeSer...` 这类内部版本；把请求 URL 的版本段替换成 `alpha`/`dogfood` 即可调用未公开实现（部分 API 还支持 `staging_` 前缀）。
- **未文档化字段**：dogfood 版本列出的基础 Type 中多出 `googleOptions` 对象，字段包括 `gslbTarget`、`descriptorUrlServerSpec`、`injectProject`、`ownershipKind`、`credentialType`、`transport`、`deleteIntent`、`isLocalProvider` 等；JSON API 文档未记录这些字段，只能通过创建/查询 Type Provider 观察其行为。
- **Proto over HTTP 逆向 proto schema**：该 API 不支持 gRPC，但在 staging 环境接受 `Content-Type: application/x-protobuf`（生产环境报"不允许 Proto over HTTP"）。对同一对象分别用 JSON 和 protobuf 取回响应，用 `protoc --decode_raw` 解码 protobuf 得到「字段号 → 值」，与 JSON 字段对照即可恢复消息定义（如 1=name、2=id、3=insertTime 等）。protobuf 的枚举按数字传输，可从 1 开始逐个尝试构造，发现 JSON 文档里没有的枚举值（原文由此发现 `transport=GSLB`、`credentialType=ENDUSERCREDS`/`TYPE_CREDENTIAL`）。
- **GSLB 与内部寻址**：GSLB 是云厂商内部的全局负载均衡/内部 DNS 混合体，收到符号名（如 `blade:apphosting-admin`、`blade:corp-issuetracker-api`）后把流量导向内部 BNS（Borg Naming Service）地址。`transport=GSLB` 时，Deployment Manager 拉取 Type Provider 描述符的请求不再走公网，而是按 `gslbTarget`/`descriptorUrlServerSpec` 路由到内部站点。
- **为什么构成 SSRF 与危害**：Type Provider 的 `descriptorUrl` 本应是公网可访问的描述符地址，但 `transport=GSLB` 让服务端用内部身份、内部寻址去请求目标；请求携带部署管理器的服务账号凭证（原文观察到 `cloud-dm-staging@prod.google.com` 委派的服务账号），因此可访问普通用户/普通服务账号不可达的内部 API。原文通过错误信息与响应体读取了内部页面、堆栈（"仅对内部 IP 可见"），并对内部 Issue Tracker API 成功发起调用。厂商安全团队按事故处理并认定为 RCE 级（可能借此提权到内部服务），但文章未演示命令执行或 shell，实质是可读内部响应的受限 SSRF。
- **修复方式**：厂商修复后，Type Provider 的 `create`/`patch`/`update` 操作上指定 `gslbTarget` 与 `descriptorUrlServerSpec` 不再生效。

## 触发条件

- 攻击者拥有目标云项目的 API 访问权（可调用 Deployment Manager 并创建 Type Provider），即"合法租户→云平台内部"的边界。
- 云 API 存在可外部调用的未公开版本（alpha/dogfood/staging），且网关未按版本做统一鉴权/隔离。
- 该版本接受 Proto over HTTP（staging 环境常见），可用 protobuf 响应反推未文档化字段与枚举。
- 修复前：Type Provider 允许指定 `transport=GSLB` 与内部符号名作为 `gslbTarget`。

## 利用步骤

1. 在 Cloud Console Metrics/Logging 的方法列表中寻找带 `alpha`/`dogfood`/`staging_` 的 RPC 方法名，或对已知 API 逐个替换 URL 版本段尝试。
2. 访问未公开版本的基础 Type 列表，观察 `googleOptions` 字段；用 JSON API 创建最小 Type Provider 并逐个给字段赋值，依据操作错误信息判断各字段行为。
3. 用 `Content-Type: application/x-protobuf` 调 `get Type Provider`（staging 端点），保存响应并用 `protoc --decode_raw` 解码；与 JSON 响应比对，恢复字段号与字段名的映射。
4. 用 proto 编码构造创建/更新 Type Provider 的请求，从 1 开始递增枚举 `transport`、`credentialType` 的整数值，发现 `GSLB`、`ENDUSERCREDS`、`TYPE_CREDENTIAL` 等隐藏值。
5. 设置 `transport=GSLB`、`gslbTarget=<内部符号名>`、`descriptorUrlServerSpec=<同一符号名>`，创建 Type Provider；部署管理器会以服务账号身份请求内部站点。
6. 根据返回的操作错误/响应体判断内网可达性：连接失败、404、返回 HTML/内部堆栈等都会把内部信息带回；对已知内部 API 符号名可进一步调用其方法（如 listTypes）枚举资源。
7. 影响评估：确认请求身份为云服务账号（注意：不要进一步横向），按厂商要求停止并报告。

## PoC

```http
POST /deploymentmanager/staging_dogfood/projects/<PROJECT>/global/typeProviders HTTP/1.1
Host: www.googleapis.com
Authorization: Bearer <TOKEN>
Content-Type: application/json

{
  "name": "example",
  "descriptorUrl": "https://www.googleapis.com/$discovery/rest",
  "options": {},
  "googleOptions": {
    "transport": "GSLB",
    "gslbTarget": "blade:<internal-symbol>",
    "descriptorUrlServerSpec": "blade:<internal-symbol>",
    "credentialType": "OAUTH",
    "ownershipKind": "GOOGLE"
  }
}
```

```bash
# Proto over HTTP 取回同一 Type Provider 并用 protoc 解码，反推字段号
curl -s -H "Authorization: Bearer $TOKEN" \
     -H "Content-Type: application/x-protobuf" \
     "https://staging-deploymentmanager.sandbox.googleapis.com/deploymentmanager/staging_dogfood/projects/$PROJECT/global/typeProviders/example" \
     -o resp.bin
protoc --decode_raw < resp.bin
```

```text
# 原文观察到的行为（示意）
# gslbTarget=blade:apphosting-admin -> 成功对内部 GAE Test API 创建部署
# gslbTarget=blade:corp-issuetracker-api -> 可调用内部 Issue Tracker API
# 无效符号名 -> 操作失败，错误信息携带内部站点的 404/HTML/Java 堆栈
```

## 变体与关联

- **版本探测扩展**：`alpha`/`beta`/`dogfood`/`staging_`/`internal` 等版本段、发现文档（discovery doc）路径、Console 指标里的方法名；同一思路适用于其他云厂商的未公开 API 端点枚举。
- **protobuf 逆向扩展**：`protoc --decode_raw` 只给字段号，需要与 JSON 表示比对恢复字段名；枚举按数字暴力枚举；同一 API 的 gRPC/Proto over HTTP/JSON 三种表示可交叉验证。
- **关联**：云服务内部 SSRF 与元数据攻击见 `cloud/metadata` 卡族（SSRF 读实例元数据）；服务账号身份与权限提升见 `cloud/cloud-iam` 卡族。本卡的核心是"外部租户借平台服务的内部身份访问内部网络"。
- **边界**：需要目标云厂商存在此类未公开版本与字段（多数已修复或不对外开放）；已修复环境该链不可用；文章未演示命令执行，影响按 SSRF/内部身份访问评估，厂商 RCE 定级基于潜在提权。

## 检测与防御

- **云厂商侧**：未公开/内部版本不通过公网 GFE 暴露，或在网关层统一鉴权与版本白名单；JSON 与 protobuf 两种表示做同等的字段过滤（未文档化字段在 protobuf 中也要拒绝）；内部 GSLB 符号名不进入外部可写字段，服务端拉取描述符时限制目标为公网白名单。
- **租户侧/审计**：监控 Type Provider 创建/更新中的 `googleOptions`/`gslbTarget` 字段使用与异常版本号调用；对云服务账号的异常内部请求（跨项目/内部域名）告警。
- **检测**：同一租户短时间内请求 URL 版本段在 v2/alpha/dogfood/staging 间切换；`Content-Type: application/x-protobuf` 出现在通常 JSON 的 API 上；Type Provider 操作失败信息中出现内部站点 HTML/堆栈；云服务发起的内部符号名解析。
- **防御原则**：内部字段与内部版本不应依赖"未公开"作为安全边界；服务端发起请求的组件（部署/CI/模板服务）默认禁止访问内网，除非显式白名单。
