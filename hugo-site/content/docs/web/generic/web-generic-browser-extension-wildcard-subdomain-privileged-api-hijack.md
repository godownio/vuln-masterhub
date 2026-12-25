---
id: web-generic-browser-extension-wildcard-subdomain-privileged-api-hijack
title: Chrome 扩展把特权 API 暴露给页面且 manifest 通配大量域名/子域（externally_connectable `*://*.example.com/*`、content_scripts matches）：任一子域过期被接管或被 XSS，即可调用扩展特权 API 窃取用户数据
type: scenario
domain: web
path: web/generic
technique: browser-extension-wildcard-subdomain-privileged-api-hijack
tags:
- browser-extension
- chrome
- subdomain-takeover
- externally-connectable
- content-script
- privileged-api
- data-theft
- wildcard
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1431
  verified_at: '2026-12-20T16:07:22+08:00'
  notes: 已对照原文核对：externally_connectable 通配 *://*.example.com/* 示例、content_scripts matches 铺到大量子域/域名变体、任一子域过期被接管或 XSS/可上传 HTML 即可调用页面暴露的扩展特权 API 读取用户信息/关闭 VPN，均与原文一致；产品已匿名，PoC 桥名沿用原文；未实测。
url: /docs/web/generic/web-generic-browser-extension-wildcard-subdomain-privileged-api-hijack/
draft: false
kb_aliases:
- 扩展子域攻击面过大
- externally_connectable 通配子域
- content_scripts matches 通配子域
- 过期子域接管劫持扩展
- 扩展特权 API 劫持
- 浏览器扩展去匿名化
- page_api 暴露扩展权限
---

## 一句话结论

当 Chrome 扩展为了让自己官网页面能调用扩展能力，把特权 API 经 `externally_connectable` 或 `content_scripts.matches` 开放给「本域的所有子域」时，安全边界就整体挪到了任意子域上：只要几十个子域里有任意一个能执行攻击者 JS（子域 XSS、可上传 HTML），或者某个过期/悬空子域被攻击者注册接管，攻击者就能在自有页面里调用扩展暴露的特权 API（例如读取用户信息/认证令牌、开关 VPN），绕过扩展的保护并去匿名化用户。

## 原理

- **权限外移的模式**：扩展需要让自家网站页面触发扩展特权逻辑（检索用户信息、维护白名单站点、切换 VPN 等），常见做法是扩大 manifest 的匹配面——`externally_connectable.matches`（允许哪些网页的来源向后台发消息）或 `content_scripts.matches`（内容脚本注入哪些页面）+ 内容脚本把 API 挂到页面 `window` 上供页面脚本调用。
- **通配子域的后果**：官方文档示例本身就会写成 `"externally_connectable": { "matches": ["*://*.example.com/*"] }`（http/https 的所有子域）；content_scripts 也常把主域和几十个国家的变体域全列上。开发上方便，但安全屏障从「受 CSP、导航白名单保护的后台页」被搬到了「所有子域」。
- **子域 = 可控入口**：任一子域有 XSS、能上传含恶意代码的 HTML，或属于过期域名被注册、DNS 悬空（CNAME 指向未占用云资源/旧 IP）等接管场景，攻击者即可在该子域上执行任意 JS；因为 manifest 匹配该来源，注入的内容脚本/放行的外部消息会把特权 API 暴露给攻击者脚本。
- **实例（某 VPN 扩展）**：manifest `content_scripts` 的 `matches` 列出几十个 `*://*.<域名>/*` 变体，`js: ["scripts/page_api.js"]`、`run_at: "document_start"`；`page_api.js` 允许页面调用扩展特权 API（检索用户信息、站点白名单、开关代理等）。其中某个域已过期可注册——买下并搭站后，页面里调用扩展暴露的 `__zm` 接口即可拿到所有用户信息（认证令牌、邮箱等），并关闭 VPN，实现去匿名化。

## 触发条件

- 扩展 manifest 用 `*://*.<domain>/*` 形式通配子域（`externally_connectable.matches` 或 `content_scripts.matches`），或把匹配面铺到几十个域名/子域；
- 暴露给页面的扩展 API 带有读敏感数据或修改安全设置的特权能力（读取用户信息/token、改代理/VPN 状态等）；
- 攻击者能控制其中任一子域：过期域名可注册、CNAME/资源悬空、子域存在 XSS、子域有用户可控 HTML 上传；
- 受害者安装了该扩展，并访问攻击者控制的该子域页面。

## 利用步骤

1. 拿到扩展安装包/商店包，读 `manifest.json`：看 `externally_connectable.matches` 与 `content_scripts[].matches` 是否含子域通配或大量域名；读注入的 JS（如 page_api.js）看暴露了什么 `window` 接口、各接口能做什么。
2. 枚举匹配面内的子域，排查可接管项：过期域名（可注册）、悬空 CNAME/A 记录、失效的云资源等。
3. 注册/接管该子域并搭站（`*://` 允许 http 时也可用 http，便于中间人；用 https 更稳）。
4. 受害者打开该子域页面时，扩展按 `matches` 注入内容脚本（`run_at: document_start` 时先注入），页面脚本直接调用暴露的扩展 API。
5. 读取敏感数据并外带，或调用特权操作（如关掉 VPN、改白名单）。

## PoC

```js
// 在被接管的子域页面上，扩展内容脚本暴露的桥（示例命名）
__zm.getData(function(results) {
    console.log(results);   // 用户信息：认证令牌、邮箱等
});
__zm.toggle(false);          // 关闭 VPN
```

manifest 中易踩坑的匹配写法（示例）：

```json
{
  "externally_connectable": { "matches": ["*://*.example.com/*"] }
}
```

```json
{
  "content_scripts": [{
    "js": ["scripts/page_api.js"],
    "matches": ["*://*.example.com/*", "*://*.example.co.uk/*"],
    "run_at": "document_start"
  }]
}
```

## 变体与关联

- 关联 [[web-generic-browser-extension-postmessage-bridge-xhr-sop-bypass]]、[[web-generic-browser-extension-postmessage-forged-message]]：内容脚本 postMessage 桥不校验来源的同族问题（本卡是「来源白名单本身过宽」）。
- 关联 [[cloud-subdomain-takeover-dangling-cname-trafficmanager-register]]、[[cloud-cloud-object-storage-dangling-cname-bucket-takeover]]：子域接管通用原语；本卡是把子域接管用于攻击浏览器扩展的特权 API。
- 变体：子域 XSS 或子域可上传 HTML 也能作为入口，无需等域名过期；`externally_connectable` 里 `*://` 允许 http 会放大为中间人可注入；内容脚本通过 `window.postMessage` 暴露 API 时，只是把「来源白名单过宽」换成「消息来源校验不严」。
- 边界：manifest 精确列出常量主域（不带通配子域）、`onMessageExternal` 校验 `sender.id`/`sender.url`、暴露 API 仅限无敏感能力或叠加服务端 exact-origin 校验时不成立。

## 检测与防御

- 防御：`externally_connectable`/`content_scripts.matches` 精确枚举到具体主机名，不用 `*://*.domain/*`；只暴露无特权操作给页面，敏感动作（读 token、改安全设置）留在后台并做服务端来源校验；把子域纳入资产清点与悬空 CNAME/过期域名监控；官网页面加严格 CSP 降低子域 XSS 风险。
- 检测：审计扩展 manifest 中的通配子域/大批域名；子域接管监控（过期、CNAME 悬空）；扩展特权 API 被非常规页面调用、异常数量的用户信息读取。
- 分析侧：拿到扩展先看 manifest 匹配面与暴露给页面的 JS API，再枚举匹配子域找失陷/可接管点。
