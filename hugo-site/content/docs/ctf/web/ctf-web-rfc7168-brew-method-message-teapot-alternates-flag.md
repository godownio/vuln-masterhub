---
id: ctf-web-rfc7168-brew-method-message-teapot-alternates-flag
title: RFC 7168 HTCPCP-TEA 协议彩蛋：HTTP 方法改为 BREW、Content-Type 依次 message/coffeepot→message/teapot，读 300 响应的 Alternates 头找到茶类路径取 flag
type: scenario
domain: ctf
path: ctf/web
technique: rfc7168-brew-method-message-teapot-alternates
tags:
- ctf
- web
- http
- rfc7168
- htcpcp
- brew-method
- content-type
- teapot
- alternates
- status-418
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1413
  verified_at: '2026-12-20T07:52:57+08:00'
  notes: 已对照原文与截图核对 BREW/418/300 Alternates/flag{dela...} 流程；已按截图补全第一段 flag 末尾的 !。
url: /docs/ctf/web/ctf-web-rfc7168-brew-method-message-teapot-alternates-flag/
draft: false
kb_aliases:
- RFC 7168
- HTCPCP-TEA
- BREW 方法
- message/teapot
- message/coffeepot
- 418 I'M A TEAPOT
- 418 teapot 彩蛋
- Alternates 响应头
- 自定义 HTTP 方法绕方法限制
---

## 一句话结论

页面提示「换一种方法请求」且 POST 响应直接点名 RFC-7168 时，按 RFC 7168（HTCPCP-TEA 协议）把 HTTP 方法换成 `BREW`、先把 `Content-Type` 设为 `message/coffeepot`（得到 `418 I'M A TEAPOT` 提示要用茶壶），再换成 `message/teapot` 得到 `300 Multiple Choices` 并读响应头 `Alternates` 里的茶类路径（如 `black_tea`），最后对那个路径发同样带 `Content-Type: message/teapot` 的 `BREW` 请求，即拿到下一段 flag。

## 原理

- **RFC 7168 是什么**：RFC 7168 "The Hyper Text Coffee Pot Control Protocol for Tea Efflux Appliances (HTCPCP-TEA)" 是 RFC 2324（HTCPCP，含著名的 `418 I'm a teapot`）的茶壶扩展：用 `BREW` 方法控制茶壶，`POST` 被视为等同但不推荐（原文页面即回显 `The method "POST" is deprecated. See RFC-7168 for more information.`）；茶壶收到 `Content-Type: message/teapot` 的 `BREW` 消息必须按 URI 语义响应。
- **服务端为什么能收到任意方法**：Werkzeug/Flask 等网关默认允许任意 method token，路由处理函数可用 `request.method` 自行判断；出题者用 `BREW` 做隐藏分支，普通 GET/POST 只会看到「换种方法」或「POST 已弃用」。
- **逐级导航**：
  1. 对目标 URI 发 `BREW` + `Content-Type: message/coffeepot` → 服务端按「不能给茶壶冲咖啡」返回 `418 I'M A TEAPOT`，提示回忆第一段 flag（第一段 flag 文案即 `i_canN0t_BReW_c0ffEE!`，双关"不能 BREW 咖啡"）。
  2. 把 Content-Type 改成协议规定的 `message/teapot` → 返回 `300 MULTIPLE CHOICES`，`Alternates` 响应头列出可用茶类：`{"/<path>/black_tea" {type message/teapot}}`（RFC 7168 约定 `BREW /` 时用 Alternates 头给出茶包列表）。
  3. 对 Alternates 给出的 `/.../black_tea` 再发 `BREW` + `message/teapot` → 200，响应体即 flag。
- **提示词本身给线索**：`Try using other methods to request this page.`（method 双关 options 与 HTTP 方法）；POST 响应直接给出 RFC 编号，照 RFC 7168 第 2.1 节即可推出方法 `BREW` 与媒体类型 `message/teapot`。
- **关联彩蛋**：同一站点前一步用 418 状态码引导到 `/identity`（"I am a teapot"），本卡是同一 RFC 梗的进阶用法。

## 触发条件

- CTF Web 题目页面出现「Try using other methods」「method deprecated, see RFC-XXXX」或直接给出 418/茶壶文案。
- 服务端（Flask/Werkzeug、Node 等）接受自定义 HTTP 方法并在路由层按 method / Content-Type 分支。
- 攻击者可用 Burp Repeater/curl 自定义请求方法与 Content-Type（浏览器表单无法发 BREW）。

## 利用步骤

1. 用 GET 访问目标页面，响应提示「换一种方法请求」；按提示改 POST，得到「POST is deprecated, see RFC-7168」。
2. 搜索 RFC 7168，确认协议要求 `BREW` 方法与 `Content-Type: message/teapot`；`POST` 仅等价兼容、`418` 表示不能冲咖啡。
3. 在 Repeater 中把方法改成 `BREW`，加 `Content-Type: message/coffeepot`，发送 → 返回 `418 I'M A TEAPOT` 及「回忆第一段 flag」的提示。
4. 把 Content-Type 改成 `message/teapot` 重发 → 返回 `300 MULTIPLE CHOICES`，看响应头 `Alternates` 得到茶类路径（如 `black_tea`）。
5. 把请求行 URI 换成该茶类路径（遵守 RFC 的绝对路径写法），保持 `BREW` + `message/teapot` 发送 → 200 响应体给 flag。
6. 若 300 的 Alternates 有多个茶类，逐个尝试；若发 `BREW /` 得到 Alternates 列表，也可从 `/` 开始逐级导航。

## PoC

```http
# 1) 直接 GET 只看到提示；POST 回显 method deprecated（指向 RFC-7168）
POST /<hidden>tea/ HTTP/1.1
Host: <target>

# 2) BREW + message/coffeepot → 418 I'M A TEAPOT（提示"不能 BREW 咖啡"）
BREW /<hidden>tea/ HTTP/1.1
Host: <target>
Content-Type: message/coffeepot

# 3) 改 message/teapot → 300 MULTIPLE CHOICES
BREW /<hidden>tea/ HTTP/1.1
Host: <target>
Content-Type: message/teapot

HTTP/1.0 300 MULTIPLE CHOICES
Alternates: {"/<hidden>tea/black_tea" {type message/teapot}}

# 4) 对 Alternates 给出的路径重发 → 200 flag
BREW /<hidden>tea/black_tea HTTP/1.1
Host: <target>
Content-Type: message/teapot
```

curl 等价：

```bash
curl -i -X BREW -H 'Content-Type: message/teapot' 'http://<target>/<hidden>tea/black_tea'
```

## 变体与关联

- 同源彩蛋：先看状态码本身（`418 I'M A TEAPOT` 等非常规状态码）找到隐藏路径/提示，再进入本卡的 RFC 7168 协议流程；亦可参考 [[ctf-web-http-response-header-flag-setcookie-hint]] 的响应头找线索思路。
- 自定义方法/PUT-DELETE 路由绕过类：服务端按 `request.method` 分支或只拦截 GET/POST 时，换 `PUT`/`OPTIONS`/任意 token 可命中隐藏 handler；Werkzeug 默认不校验 method 合法性。
- RFC 2324/7168 其他梗：`418`、`message/coffeepot`、`Alternates` 头、`Accept-Additions` 头等，不同题目可能只考其中一两个。

## 检测与防御

- 若在真实业务中需要限制方法：网关/框架显式白名单允许的 method，未知方法一律 405，不把业务分支建在自定义 method 上。
- 日志中关注非常规 method（BREW、PROPFIND 等）与异常 Content-Type（message/teapot、message/coffeepot）。
- 本题型防御无意义；对普通站点而言，隐藏接口不能只依赖 method 或 Content-Type 区分，仍应做鉴权。
