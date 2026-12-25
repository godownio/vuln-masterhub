---
id: defense-detection-sliver-http-c2-poll-signatures
title: Sliver HTTP C2 流量识别：随机字典 URL + 默认 Chrome UA + 轮询 204 与 no-store/PHPSESSID 响应特征
type: scenario
domain: defense
path: defense/detection
technique: sliver-http-c2-traffic-signatures
tags:
- defense
- detection
- sliver
- c2
- http
- ja3
- traffic-analysis
- suricata
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1143
  verified_at: '2026-12-13T10:23:00+08:00'
  notes: 已对照原文 HTTP 章节源码与流量截图核对；c2profile 随机字典、默认 UA、no-store 响应头、PHPSESSID 32 位 hex、poll 204 均一致；修正会话初始化扩展名为 html；JA3 仅作辅助与原文一致；规则为示例未实测
url: /docs/defense/detection/defense-detection-sliver-http-c2-poll-signatures/
draft: false
kb_aliases:
- Sliver HTTP C2 检测
- sliver 204 poll
- c2profile 随机字典 URL
- Sliver 默认 Chrome UA
- Sliver ja3 19e29534
- PHPSESSID C2 响应
---

## 一句话结论

Sliver HTTP C2 的请求 URL 由 `http-c2.json`（c2profile）里的路径/文件名/扩展名字典随机拼接，单看 URL 规则覆盖率有限；相对稳定的组合特征是：会话初始化 `POST <随机路径>/<session_file>.html?<短参数>=<随机串>&...`（`start_session_file_ext` 默认 `.html`，如规则示例的 register.html/login.html）、未自定义时按目标 OS 生成的默认 Chrome UA、响应固定 `Cache-Control: no-store, no-cache, must-revalidate` 且带 `Set-Cookie: PHPSESSID=<32 位 hex>; HttpOnly`、以及轮询请求大量返回 `204 No Content`。JA3 只可作辅助，因为 Go `crypto/tls` 的指纹与正常业务流量重合。

## 原理

- **随机字典 URL**：源码 `GenerateDefaultHTTPC2Config` 给出 `PathSegments`、`PollFileExtension`（默认 `.js`）、`SessionFileExtension`（默认 `.php`）、`StartSessionFileExtension`（`.html`）、`StagerFileExtension`（`.woff`）、`CloseFileExtension`（`.png`）等字段；生成 implant 时 `RandomizeImplantConfig` 再按字典随机选路径段。默认配置里可见 `register.html`、`login.php`、`api/upload/oauth2` 等仿正常站点路径，请求表现为随机组合（如 `POST /oauth2callback/db/authenticate/namespaces/.../login.html?f=42657616&h=11190481`）。
- **默认 UA**：`UserAgent` 为空时按 `goos/goarch` 生成 Chrome UA（Windows/Linux/macOS 三种模板，版本由 `ChromeVer` 计算）。多数使用者不会自定义，因此"与目标 OS 不匹配或版本可疑的默认 Chrome UA"是弱特征。
- **响应头固定值**：服务端 `noCacheHeader` 固定追加 `Cache-Control: no-store, no-cache, must-revalidate`；会话初始化响应还带 `Set-Cookie: PHPSESSID=<32 hex>; HttpOnly`，头部顺序为 `Cache-Control / Set-Cookie / Date`。Cookie 候选名来自源码中的 `Cookies` 列表（`PHPSESSID`、`SID`、`SSID`、`APISID`、`csrf-state`、`AWSALBCORS` 等）。
- **轮询 204**：`pollHandler` 在有消息时返回 200 并写加密 envelope，无消息且超过 `getServerPollTimeout()` 时统一 `WriteHeader(204)` + no-store 头。implant 高频轮询时会产生大量 204，正常浏览器/业务流量一般不会持续出现高比例 204，这是相对强的统计特征。
- **JA3 非唯一**：抓包得到的 JA3 为 `19e29534fd49dd27d09234e639c4057e`（HTTP）、mTLS 同为该 JA3、JA3S `f4febc55ea12b31ae17cfb7e614afda8`；但这是 Go `crypto/tls` 库的通用指纹，生产环境中正常业务也可能相同，因此只能与 URL/UA/204 等组合使用。
- **检测与对抗**：字典可以自定义（源码注释甚至建议用 ChatGPT 生成字典），自定义后 URL 规则几乎无法穷举；默认配置（默认 UA、默认 cookie 名、固定响应头、204 轮询）才是更稳的检测点。

## 触发条件

- 可获取 HTTP(S) 流量镜像、Suricata/Zeek HTTP 日志或代理日志（TLS 场景需 JA3/证书等元数据）。
- 目标使用 Sliver HTTP(S) C2，且至少部分保留默认行为（默认 UA/cookie/响应头/204 轮询）。
- 有基线可区分正常业务中的 204 比例与 Chrome UA 分布。
- 授权范围内检测与告警，避免把共享 Go TLS 指纹的正常业务误判。

## 检测步骤

1. 在 HTTP 日志中筛 `POST` 到仿站点路径且查询参数为短键+随机值的请求（`?...=<8-11 位字母数字>`），重点关注同一目的 IP 上路径随机变化、参数名极短且随机的会话。
2. 检查请求 UA：是否为与目标 OS 对应的默认 Chrome 模板（`Mozilla/5.0 (Windows NT 10.0; Win64; x64) ... Chrome/<版本> Safari/537.36`），且缺少真实浏览器常见头（如 Accept）。
3. 检查响应：`Cache-Control: no-store, no-cache, must-revalidate` 是否固定出现；`Set-Cookie: PHPSESSID=<32 hex>` 的 hex 长度与 `HttpOnly` 位置是否匹配；头部顺序是否为 `Cache-Control/Set-Cookie/Date`。
4. 统计轮询：同一客户端到同一服务端的请求中 `204 No Content` 占比；持续高频 204 且 URL 为随机 js/png/php 路径时提高评分。
5. 提取 JA3/JA3S：与 `19e29534...`/`f4febc...` 比对仅作加分项，必须与上述特征或端点告警联合，避免误报。
6. 与主机侧告警（PowerShell 子进程、令牌错位、远程线程注入等 Sliver 行为）按五元组和时间线关联确认。

## PoC

```text
# Suricata 示例：会话初始化请求（URL 特征 + UA + 无 Accept 头）
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Sliver HTTP SessionInit Request";
  flow:established,to_server; http.method; content:"POST";
  http.uri; content:"/login.html?"; fast_pattern;
  pcre:"/^\/(?:(?:api|upload|oauth2|db|v1|rest)\/){0,13}login\.html\?.*[a-z_]{1,2}=[a-z_0-9]{8,11}&[a-z_]{1,2}=[a-z_0-9]{8,11}/";
  http.user_agent; content:" AppleWebKit/537.36 (KHTML, like Gecko) Chrome/"; content:" Safari/537.36"; endswith;
  http.header_names; content:!"|0d 0a|Accept|0d 0a|";
  classtype:command-and-control; sid:2852657; rev:3;)

# 响应特征
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Sliver HTTP SessionInit Response";
  flow:established,to_client;
  http.header; content:"Cache-Control|3a 20|no-store, no-cache, must-revalidate|0d 0a|Date|3a 20|"; startswith;
  http.header_names; content:"|0d 0a|Cache-Control|0d 0a|Set-Cookie|0d 0a|Date|0d 0a|"; startswith;
  http.cookie; content:"PHPSESSID="; startswith; pcre:"/^PHPSESSID=[a-f0-9]{32}\x3b/";
  classtype:command-and-control; sid:2852718; rev:1;)
```

说明：字典自定义后 URL 规则会大面积失效，需以 204 比例、响应头固定值、默认 UA 与端点行为为主；规则仅为示例，需按环境调优。

## 变体与关联

- 变体：自定义 `http-c2.json` 字典（路径/文件名/UA/cookie 全换）时，URL 与 cookie 特征失效，只剩 204 轮询比例、TLS 元数据与端点行为。
- 变体：HTTPS/mTLS 通道只能看 JA3/JA3S 与端口（默认 31337），JA3 与正常 Go 流量重合，见 [[defense-detection-sliver-default-tls-jarm-31337]]。
- 关联：[[defense-detection-cobaltstrike-http-beacon-response-weak-signature]]（同为 HTTP C2 弱特征组合）、[[defense-detection-blacknet-http-c2-heartbeat-traffic]]。
- 边界：纯域前置/CDN、随机字典全自定义、低频轮询都会削弱以上特征；必须结合威胁情报和主机侧证据。

## 检测与防御

- 出口侧：限制直连可疑 IP/端口，启用 TLS 元数据与 JA3/JA4 记录；对高比例 204、固定 no-store 响应头、短随机参数建立检测规则。
- 端点侧：监控 PowerShell 子进程、远程线程注入、令牌模拟等 Sliver 行为，与网络告警做时间线关联。
- 策略：检测规则需接受"覆盖率 vs 误报"的权衡，默认配置优先覆盖，自定义配置依赖行为与情报。
