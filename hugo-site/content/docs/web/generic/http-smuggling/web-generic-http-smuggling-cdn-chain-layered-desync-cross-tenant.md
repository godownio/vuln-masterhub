---
id: web-generic-http-smuggling-cdn-chain-layered-desync-cross-tenant
title: 多层 CDN/代理链走私（CDN Chaining）：同厂商双层 Akamai 之间也能 desync 并在受害站 CDN 网络内投递他站内容；SaaS 多租户共用前端时可把请求路由到同平台其他系统
type: scenario
domain: web
path: web/generic/http-smuggling
technique: cdn-chaining-layered-desync-cross-tenant
tags:
- http-smuggling
- cdn
- cdn-chaining
- multi-tenant
- akamai
- desync
- response-misalignment
- http1
cve: []
severity: high
confidence: low
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1285
  verified_at: '2026-12-15T04:32:05+08:00'
  notes: 已对照原文及图片核对：双层 Akamai 与 SaaS 多租户段落原文仅简述，卡片已标注无完整 PoC 且 confidence low；未复现
url: /docs/web/generic/http-smuggling/web-generic-http-smuggling-cdn-chain-layered-desync-cross-tenant/
draft: false
kb_aliases:
- CDN chaining desync
- 多层 CDN 走私
- Akamai 双层 desync
- SaaS 多租户走私跨系统
- CDN 链式去同步
---

## 一句话结论

当站点由多层反向代理/CDN 串联（甚至同一厂商的双层 Akamai）时，相邻两层之间的解析差异同样可被 desync：用走私让一层对某 URL 生成的响应错位地落到另一请求上，可在受害站的 CDN 网络内为他站内容提供缓存/响应；同类思路适用于共用前端的 SaaS 多租户平台，把走私请求定向到同平台上的其他租户系统。

## 原理

- 代理链（client → CDN layer1 → CDN layer2 → origin）中每一对相邻组件都是一次"前端/后端"解析边界；层数越多，desync 的边界与机会越多，且后一层往往假设前一层已做过规范化。
- 案例：一个目标使用了两层 Akamai。尽管同为 Akamai，两层之间的解析/转发并不一致，攻击者能把它们 desync（外层 `POST /cow.jpg` + `0` 块 + 内层 `GET / HTTP/1.1` + `Host: www.redhat.com` 等），使受害站点（redacted.com）的 CDN 网络对 `/cow.jpg` 返回 Red Hat 的首页内容——在受害站点的命名空间内提供他站内容。
- 为什么危害放大：CDN 是大量用户共享的缓存/路由层；在 CDN 网络内部错位，可能跨站点、跨租户投递或缓存内容，影响面上限更高。
- SaaS 多租户：同一 SaaS 平台的前端后面挂多个租户系统；走私请求可绕过前端按租户的路由/隔离，把请求导向同一平台上的不同系统（原文作者称借此攻破一个建立在知名 SaaS 平台上的关键网站）。
- 为什么成立：每一层对"请求在哪里结束"的判定相互独立，协议允许的模糊性在多层被放大；"同厂商/同供应商"不等于同配置、同版本，也不能保证解析一致。

## 触发条件

- 目标存在两层及以上的 CDN/反向代理链，相邻层对 HTTP 解析存在差异（TE 处理、CL 优先级、规范化等）。
- 前端/CDN 会缓存响应或按 URL/Host 路由，且错位响应会落入其他请求/其他租户的命名空间。
- SaaS 多租户场景：平台前端按租户路由而后端共享连接/网络，走私请求可用不同 Host/路径命中同平台其他系统。
- 攻击者可逐层试探解析差异，并有可观察的响应差异判定错位。

## 利用步骤

1. 指纹识别代理链层数与厂商（Via/X-Cache/Akamai 等响应特征、CNAME、行为差异），确认存在多层。
2. 对相邻层逐层做走私检测（时间延迟/差分响应），判断哪两层之间存在解析不一致及方向（CL.TE/TE.CL/其他）。
3. 构造跨层错位请求：外层用可缓存的 URL（如 `/cow.jpg`）并嵌入内层带另一 `Host` 的请求（如 `Host: www.redhat.com`），触发后检查外层 URL 是否返回了内层请求的响应内容（他站首页）。
4. 在 SaaS 多租户平台上，把走私请求的 Host/路径换成同平台其他系统的目标，观察响应是否来自另一租户/系统。
5. 确认该 URL 是否被 CDN 缓存，评估对真实用户的影响。

## PoC

无完整 PoC；案例只给出跨层错位请求的结构（外层 `POST /cow.jpg`，`Content-Length: 50`、`Transfer-Encoding: chunked`，`0` 块后接 `GET / HTTP/1.1` + `Host: www.redhat.com` + 占位头），响应显示 `/cow.jpg` 对应的内容变成 Red Hat 首页标题；公开材料未给出逐层解析差异细节与完整复现报文。

```http
POST /cow.jpg HTTP/1.1
Host: redacted.com
Content-Type: application/x-www-form-urlencoded
Content-Length: 50
Transfer-Encoding: chunked

0

GET / HTTP/1.1
Host: www.redhat.com
X: XGET / ...
```

## 变体与关联

- 关联：[[web-generic-http-smuggling-cl-te-basic-chunk-prefix]]、[[web-generic-http-smuggling-te-cl-basic-chunk-prefix]]、[[web-generic-http-smuggling-te-te-obfuscated-transfer-encoding]]（单层原语）；[[web-generic-cache-poisoning-smuggling-redirect-static-asset]]（走私响应进缓存）。
- 变体：多层同厂商 CDN 之间、CDN 与负载均衡之间、LB 与反向代理之间都可能形成可 desync 的边界；HTTP/2 前端→HTTP/1 后端的降级是另一类跨层差异（见 H2.CL/H2.TE 卡）。
- 边界：全链路同版本同配置、前端规范化/拒绝模糊请求、层间禁用连接复用或采用 HTTP/2 回源时失效。

## 检测与防御

- 检测：某 URL 返回与其他站点/租户相关的内容或响应头；CDN 各层日志里 URL/Host 与响应不匹配；同连接多请求错位、异常 TE/CL 组合。
- 防御：整条链统一 Web 服务器软件与配置；最外层前端规范化并拒绝模糊请求；层间禁用连接复用或改用 HTTP/2 回源；缓存键隔离域名/租户；跨租户后端路由必须鉴权而非仅靠 Host。
- 加固：多层 CDN 时逐层校验 Host 与路由；监控 CDN 内异常的跨站响应。
