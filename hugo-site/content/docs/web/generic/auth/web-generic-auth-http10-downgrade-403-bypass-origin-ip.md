---
id: web-generic-auth-http10-downgrade-403-bypass-origin-ip
title: HTTP/1.0 协议降级绕过 403：受保护路径改请求行后放行，并从 302 Location 泄露源站/内网 IP
type: scenario
domain: web
path: web/generic/auth
technique: http10-downgrade-403-bypass-redirect-origin-ip
tags:
- web
- auth
- access-control
- bypass
- 403
- http10
- cdn
- origin-ip
- info-leak
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1166
  verified_at: '2026-12-13T14:47:54+08:00'
  notes: 已对照原文与全部12张截图核对：HTTP/1.1访问reach%2fsip.svc返回403、HTTP/1.0返回200并回显内部Lync主机名；knowledge.microsoft.com在HTTP/1.1下Location为公共域名、HTTP/1.0下为10.45.251.17，两处实证与卡一致；大小写200绕过无截图证据未入卡，判定合理
url: /docs/web/generic/auth/web-generic-auth-http10-downgrade-403-bypass-origin-ip/
draft: false
kb_aliases:
- HTTP/1.0 绕过 403
- 协议版本降级绕过
- HTTP/1.0 bypass
- HTTP/1.0 看真实IP
- 302 Location 泄露内网 IP
- 降级请求探测源站
---

## 一句话结论

对返回 403 的路径把请求行从 `HTTP/1.1` 降级为 `HTTP/1.0` 重放，可能绕过只对 HTTP/1.1 生效的 WAF/CDN/前端访问规则，直接访问到受保护内部服务（案例 `/reach%2fsip.svc` 由 403 变 200 并泄露内部 Lync 主机名）；对 CDN 前置站点，HTTP/1.0 请求的 301/302 `Location` 还可能从公共域名变为源站/内网 IP（案例 `Location: https://10.45.251.17/`），可据此定位真实资产。

## 原理

- **协议版本走了不同处理链**：不少 WAF、CDN、反向代理和旧版 IIS/ASP.NET 对 HTTP/1.1 与 HTTP/1.0 的请求行、Host 要求、连接语义（keep-alive/chunked）处理不同；访问控制规则可能只挂在 1.1 的解析路径上，1.0 请求绕过规则或落到默认 virtual host，从而未触发 403。
- **Host 可缺省**：HTTP/1.0 允许没有 `Host` 头，部分服务器会回退到默认站点或按绑定地址生成绝对 URL；这既可能导致 403 规则不命中，也可能让重定向/认证响应带出内部地址。
- **重定向泄露源站**：CDN/反代在后端生成绝对重定向 URL 时，如果使用服务器绑定的内部 IP（案例 `10.45.251.17`）而非公共域名，攻击者通过 HTTP/1.0 触发该分支即可得到源站/内网地址；案例中同一路径 HTTP/1.1 的 `Location` 是公共域名 `https://knowledge.microsoft.com/`，HTTP/1.0 变为 `https://10.45.251.17/`。
- **判定看内容不看状态码**：200 可能是软 404/默认页，必须对比响应长度、body 哈希与是否包含受保护数据/内部主机名，才能确认绕过有效。

## 触发条件

- 目标路径对未授权/外部请求返回 403（或 401），且存在 WAF/CDN/反代/框架级的访问规则。
- 前置设备或应用对 HTTP/1.0 与 HTTP/1.1 处理不一致（旧 IIS/ASP.NET、部分 CDN、定制网关等）。
- 服务器接受 HTTP/1.0 请求（未在边缘强制拒绝或升级）。
- CDN 场景下，源站会以绝对 URL 重定向且使用内部/源站主机名或 IP。

## 利用步骤

1. 基线：用 Burp/curl 以 HTTP/1.1 请求受保护路径，记录 403 页面与响应头。
2. 降级：把请求行改为 `HTTP/1.0`（Host 可保留；也可按变体尝试删除 Host）重放，比较状态码、长度与 body。
3. 若 200：确认响应是否为受保护内容（内部服务页面、接口数据、内部主机名），不要仅凭状态码判定。
4. 查重定向：对站点根或任意路径发 HTTP/1.0 请求，检查 301/302 的 `Location` 是否为内网/源站 IP 或内部主机名；对得到的 IP 做 Host 绑定直连或证书/端口比对，确认源站。
5. 结合其他 403 绕过字典（路径后缀、编码穿越、大小写、X-Original-URL 等）与 Host 变体继续尝试。

## PoC

案例中的对比请求（请求行降级，实际按目标调整 Host/路径）：

```http
GET /reach%2fsip.svc HTTP/1.1
Host: lyncdiscover.microsoft.com

HTTP/1.1 403 Forbidden
```

```http
GET /reach%2fsip.svc HTTP/1.0
Host: lyncdiscover.microsoft.com

HTTP/1.1 200 OK
...
<a href="http://am33e00edg11.infra.lync.com:8080/Reach/Sip.svc?disco=">
```

CDN 重定向泄露源站：

```http
GET / HTTP/1.1
Host: knowledge.microsoft.com

HTTP/1.1 302 Found
Location: https://knowledge.microsoft.com/
```

```http
GET / HTTP/1.0
Host: knowledge.microsoft.com

HTTP/1.1 302 Found
Location: https://10.45.251.17/
```

curl 等价操作（仅授权目标）：

```bash
curl --http1.0 -i https://target/protected/path
curl --http1.0 -I https://cdn-fronted.target/
```

## 变体与关联

- 变体：HTTP/1.0 下省略 `Host` 头，观察 401 `WWW-Authenticate` realm 或 302 `Location` 是否带出内部地址（IIS/Exchange 场景见 `pentest-exchange-owa-autodiscover-http10-realm-internal-ip`）。
- 变体：其他降级/畸形请求行（HTTP/0.9、无效版本、重复 Host、绝对 URI 形式）也可能命中不同的解析分支；可与 HTTP 请求走私的协议解析差异思路结合。
- 关联：`web-generic-auth-403-resource-suffix-path-dictionary-bypass`（403 路径字典绕过，可与协议降级组合）；`pentest-recon-cdn-detection-multiregion-ping-origin-ip`、`pentest-recon-censys-cert-origin-ip-hosts`（其他源站 IP 定位手段，可交叉验证）。
- 边界：同一站点可能只有个别路径/虚拟主机受影响；HTTP/1.0 返回的 200 也可能是默认站点首页，需要以内容与内部主机名证据确认。案例中的目标为微软公网资产，复现仅用于技术验证。

## 检测与防御

- 边缘统一：在 CDN/反代/WAF 层拒绝或归一化 HTTP/1.0（强制升级到 1.1 并校验 Host），确保所有协议版本走同一访问控制链。
- 规范重定向：后端生成绝对 URL 时使用配置的公共域名，禁止用服务器绑定 IP 拼接 `Location`；对外响应不出现内网地址。
- 隐藏源站：源站 IP 不暴露、仅允许 CDN 回源 IP 访问；定期排查证书、DNS、邮件头、重定向等泄露渠道。
- 检测特征：短时间内同一路径 HTTP/1.1→403 与 HTTP/1.0→200 的对比请求；HTTP/1.0 且缺 Host/异常 Host 的请求；响应 `Location` 或 realm 中出现 10/8、172.16/12、192.168/16 等内网地址。
- 兜底：即使路径绕过，敏感接口仍需服务端会话与角色校验，不能仅依赖边缘规则。
