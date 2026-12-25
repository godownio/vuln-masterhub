---
id: web-generic-cache-poisoning-cdn-edge-ip-enumeration-targeted-edge-poisoning
title: 绕过 CDN 边缘缓存地域隔离的定向投毒：CloudFront 用公共 DNS 地理查询找区域 IP、Cloudflare 用官方 IP 列表 + /cdn-cgi/trace 扫出各 colo，再经 curl --resolve / Burp Host 覆盖直连指定边缘节点逐个投毒
type: scenario
domain: web
path: web/generic/cache-poisoning
technique: cache-poisoning-cdn-edge-ip-enum-targeted-edge-poison
tags:
- web
- cache-poisoning
- cdn
- cloudfront
- cloudflare
- colo
- edge-cache
- geo-targeting
- host-header
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1444
  verified_at: '2026-12-21T00:02:18+08:00'
  notes: 已对照原文核对：CloudFront 用公共全球 DNS 查询找区域边缘 IP + curl --resolve/Burp hostname 覆盖、Cloudflare ips-v4 官方列表 + zmap/zgrab/jq/sed 扫 /cdn-cgi/trace 得 IP→colo（LHR/EWR/AMS/DME/SIN/MSP/IAD/AKL/YVR 9 个示例）与直连指定边缘 IP 投毒均与原文一致。未实测。
url: /docs/web/generic/cache-poisoning/web-generic-cache-poisoning-cdn-edge-ip-enumeration-targeted-edge-poisoning/
draft: false
kb_aliases:
- 跨云投毒
- cross-cloud poisoning
- CDN 边缘节点投毒
- CloudFront 区域缓存投毒
- Cloudflare IP 列表 colo 扫描
- curl --resolve 定向投毒
- 按地域投毒 CloudFront
- zgrab cdn-cgi trace
---

## 一句话结论

CDN 在每个地域/数据中心（CloudFront 的 edge location、Cloudflare 的 colo）各存一份缓存，只在一个节点投毒只影响该节点的用户。要“全量”投毒未必要租一堆 VPS：CloudFront 可用免费在线全球 DNS 查询服务解析出不同地理位置的边缘 IP，再用 curl/Burp 的 hostname 覆盖（Host 头）直接向目标 IP 发投毒请求；Cloudflare 公开全部 IP 段列表，写脚本对每个 IP 请求 `https://<target>/cdn-cgi/trace` 并记录返回的 `colo`，得到“IP → 数据中心”映射，再对需要的边缘 IP 逐个直连投毒。

## 原理

- **每节点独立缓存**：CDN 边缘节点各自缓存；攻击者从自己的位置只能自然命中最近的几个节点。若评审给 CloudFront 投毒的“实现难度”标成 high，理由是“可能要租好几个 VPS 才能毒到所有 CloudFront 缓存”。
- **CloudFront：按地域找 IP**：很多在线服务提供“从全球多地发起 DNS 查询”的结果（如全球 DNS checker），可以列出目标域名在各地区解析到的 CloudFront 边缘 IP；随后用 `curl --resolve <host>:<port>:<ip>` 或 Burp 的 hostname override/直连 IP + Host 头，把投毒请求直接打到指定区域节点。
- **Cloudflare：全 IP + colo 映射**：Cloudflare 公开 IP 段列表（`https://www.cloudflare.com/ips-v4`）；遍历这些 IP、对每个 IP 以目标 Host 请求 `/cdn-cgi/trace`，响应里的 `colo=XXX` 就告诉你该 IP 属于哪个数据中心（原文脚本用 zmap/zgrab/jq/sed 批量扫，输出去重后的 IP→colo 列表，例如从曼彻斯特的家能看到 LHR/EWR/AMS/DME/SIN/MSP/IAD/AKL/YVR 等多个 colo）。
- **定向投毒**：有了映射后，针对想覆盖的 colo，直接连接其 IP（Host 保持目标域名）发送带未键头的投毒请求，即可毒化该节点缓存。
- **为什么可复用**：这是“多节点 CDN 缓存投毒”的通用工程化手段，适用于所有按节点分缓存、又接受 Host 覆盖/直连 IP 的 CDN（需在授权范围内测试）。

## 触发条件

- 目标使用按地域/数据中心分片的 CDN 缓存（CloudFront、Cloudflare 等）。
- 存在未键输入可投毒缓存（如 X-Forwarded-Host）。
- 攻击者能直连 CDN 边缘 IP 并控制 Host 头（`curl --resolve`、Burp hostname override、自写脚本等）。
- Cloudflare 场景可用 `/cdn-cgi/trace` 判断 IP 所属 colo；CloudFront 场景可用公共全球 DNS 查询获得地理 IP。

## 利用步骤

1. **CloudFront**：
   - 用免费/在线的全球 DNS 查询服务，选择目标国家/地区的解析点，查目标域名的 A 记录 → 得到该地域的边缘 IP。
   - `curl --resolve www.target.example:443:<edge-ip> https://www.target.example/<path>`（或 Burp 改 hostname 解析），带上投毒头（如 `X-Forwarded-Host: attacker.example`）发请求。
   - 用同样的 Host 复验该节点是否返回被投毒响应。
2. **Cloudflare**：
   - 下载 IP 列表：`curl https://www.cloudflare.com/ips-v4`。
   - 对每个 IP 请求 `https://<target>/cdn-cgi/trace`（Host 用目标域名），解析 `colo=` 字段，建 IP→colo 表。
   - 对目标 colo 的 IP 逐个发送带投毒头的请求（必要时对同一 IP 多次，避开节点内部多实例）。
3. 目标 colo 用 `/cdn-cgi/trace`（见关联卡）确定（如社交爬虫用的 AMS）或者在所有 colo 上铺开。
4. （可选）跨地区同时投毒，用自控脚本并行发送。

## PoC

```bash
# Cloudflare：枚举 IP → colo（原文脚本思路，域名/请求体按需替换）
curl https://www.cloudflare.com/ips-v4 | sudo zmap -p80 \
  | zgrab --port 80 --data traceReq | fgrep visit_scheme \
  | jq -c '[.ip , .data.read]' cf80scheme \
  | sed -E 's/\["([0-9.]*)".*colo=([A-Z]+).*/\1 \2/' \
  | awk -F " " '!x[$2]++'
```

```text
# 输出示例（从某一地点能看到的部分 colo）：
104.28.19.112 LHR    172.64.13.163 EWR    198.41.212.78 AMS
172.64.47.124 DME    172.64.32.99 SIN     108.162.253.199 MSP
172.64.9.230 IAD     198.41.238.27 AKL    162.158.145.197 YVR
```

```bash
# CloudFront：直连指定区域边缘 IP 投毒（Host 头保持目标域名）
curl --resolve www.target.example:443:<edge-ip> \
  -H 'X-Forwarded-Host: attacker.example' \
  https://www.target.example/<path>
```

## 变体与关联

- `/cdn-cgi/trace` 用于定位社交爬虫 colo 的场景：[[web-generic-cache-poisoning-og-url-hijack-cdn-set-cookie-cache-rule-trace-colo-poison]]。
- 方法论：[[web-generic-cache-poisoning-methodology-param-miner-unkeyed-input-cache-buster-inject-verify]]。
- 相关：[[web-generic-cache-poisoning-fastly-host-header-whitelist-confusion]]（CDN 主机校验与缓存键认知差异）、[[web-generic-cache-poisoning-unkeyed-header-cookie-xss]]。
- 变体：CloudFront 也可用其它地理 DNS 数据源；Cloudflare 的 `trace` 还能读到 `loc`（IP 归属地）、`uag`（UA）等辅助信息。

## 检测与防御

- 缓存/CDN 侧：把未键头纳入键或剥离；不要把边缘 IP 与 Host 头完全解耦（启用 Host 校验/SNI 绑定）；对同一 URL 短时间从大量不同 IP/地域发来的异常头请求告警。
- 检测：同一 URL 在多个 colo 出现投毒响应；异常扫描行为（遍历 IP 段请求 `/cdn-cgi/trace` 的流量）。
- 边界：仅在授权范围内对其自有/许可目标进行测试。
