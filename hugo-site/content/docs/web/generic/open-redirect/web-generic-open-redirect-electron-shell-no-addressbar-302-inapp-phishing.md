---
id: web-generic-open-redirect-electron-shell-no-addressbar-302-inapp-phishing
title: Electron 桌面壳无地址栏 + 窗口跟随 3xx：借站内开放重定向把主窗口导航到外部域，渲染仿冒 SSO 登录页钓鱼（浏览器版因地址栏可见不受影响）
type: scenario
domain: web
path: web/generic/open-redirect
technique: electron-app-window-open-redirect-inapp-phishing
tags:
- electron
- open-redirect
- phishing
- desktop
- webview
- redirect-302
- credential-phishing
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1437
  verified_at: '2026-12-20T19:26:22+08:00'
  notes: 已对照原文与图片核对：Electron 壳无地址栏、外链走系统浏览器、站内链接窗口内打开、302 经 Burp 响应头 match/replace 验证窗口跟随 3xx 加载外站、/accounts/* 前缀跳到账号域 + 账号域 ServiceLogin continue 经 _ah/conflogin 开放重定向链、浏览器版地址栏可见故不受影响，均与原文一致；厂商/产品/人名已匿名化；原文未给出 RCE 升级链已注明；未实际复现
url: /docs/web/generic/open-redirect/web-generic-open-redirect-electron-shell-no-addressbar-302-inapp-phishing/
draft: false
kb_aliases:
- Electron 无地址栏钓鱼
- 桌面端开放重定向钓鱼
- 应用内 302 跳转外部域
- 仿冒 SSO 登录页钓鱼
- 主窗口重定向钓鱼
- 应用窗口内加载外站钓鱼
---

## 一句话结论

Electron 桌面应用没有地址栏，用户失去了确认当前域名的唯一可靠途径；当应用窗口内的链接与 3xx 重定向会在同一窗口跟随、且业务站存在开放重定向时，攻击者可构造一条以可信站域名开头的链接：受害者点击后，应用窗口直接渲染攻击者控制的仿冒 SSO 登录页，全程看不到真实域名；而同一站点的浏览器版因地址栏会显示真实域名而不受影响。

## 原理

- 该桌面客户端是 Electron 应用，本质是显示远程 Web 应用（`https://<app-host>`）的壳；Electron 窗口**没有地址栏**，用户只能相信窗口里呈现的内容来自该站。
- 地址栏是判断域名是否可信的关键指标；桌面壳缺少这一指标，于是只要主窗口能被导航到外部域，攻击者就能做出像素级仿冒登录页。
- 窗口内导航行为：聊天消息里的外站链接由系统默认浏览器打开（不能在应用窗口里直接加载外站）；但**本站域名下的链接**在 Electron 窗口内直接打开，即使返回非 200（例如 `https://<app-host>/webchannel/events`）也会留在窗口里且没有返回按钮，只能重启应用。
- 3xx 会被 Electron 窗口跟随：访问不存在的站内路径（如 `https://<app-host>/test123`）会 302 到 `https://<app-host>/u/0/?hasBeenRedirected=true`。用 Burp 把响应头里这个 Location 改写成外部站点后，应用窗口直接渲染了该外站 → 证明窗口会跟随 302 到任意外部域。
- 真实开放重定向链（无需改包）：
  1. 主站 `/accounts/<任意路径>` 整体 302 到账号域同路径：`https://<app-host>/accounts/random-url` → `https://<accounts-host>/random-url`；
  2. 账号域登录端点 `ServiceLogin?continue=<URL>` 存在公开披露的链式开放重定向：`continue` 指向某云平台的 `/_ah/conflogin?continue=<目标>&service=ah`，该端点再按 `continue` 跳到最终目标。
  - 合成链接：`https://<app-host>/accounts/ServiceLogin?continue=https://<cloud-host>/_ah/conflogin?continue=http://attacker.example/&service=ah`。
- 攻击者在 `attacker.example` 上仿冒账号域登录页；受害者只需点聊天里这条 `<app-host>` 开头的链接，Electron 窗口内最终呈现的就是仿冒登录页。
- 浏览器（Web 应用）版不受影响：地址栏会显示最终落在 `attacker.example`，用户能看出不是真实账号域。
- 原文提到该问题可进一步升级为代码执行（赏金按代码执行级别发放），但未给出具体升级链；本卡只固化「应用窗口内加载外部域 + 仿冒登录页」这一已复现部分。

## 触发条件

- Electron 桌面客户端（无地址栏）内嵌加载远程 Web 应用，窗口内直接打开本站链接并跟随 3xx 重定向；
- 外站链接默认由系统浏览器打开（否则无需绕）；
- 业务 Web 域存在开放重定向，或可经「路径前缀重定向 + 账号域 continue 链」最终落到攻击者域；
- 受害者在应用内点击攻击者构造的、以可信站域名开头的链接。

## 利用步骤

1. 确认客户端形态：Electron 壳、加载 `https://<app-host>`、无地址栏；外站链接走系统浏览器，本站链接在窗口内打开。
2. 验证窗口是否跟随 3xx 跳出域：访问会 302 的站内路径，用 Burp 对**响应头**做 match/replace，把 Location 换成自己的外站；若应用窗口渲染出外站，说明 3xx 外部导航成立。
3. 找真实开放重定向：`/accounts/*` 是否整体跳到账号域同路径；账号域 `ServiceLogin?continue=` 是否存在可链式的二级跳转（如云平台 `/_ah/conflogin?continue=`）。
4. 组合最终链接：`https://<app-host>/accounts/ServiceLogin?continue=https://<cloud-host>/_ah/conflogin?continue=http://attacker.example/&service=ah`。
5. 在 `attacker.example` 部署与真实登录页一致的仿冒页，把组合链接发到聊天消息；受害者在桌面客户端点击后窗口内直接显示仿冒页。
6. 对照：同一链接在浏览器打开时地址栏显示 `attacker.example`，说明桌面端问题是「无地址栏 + 窗口跟随重定向」所致。

## PoC

```text
# 1) 证明 Electron 窗口跟随 3xx 到外站（Burp Proxy → Match and Replace，Type: Response header）
Match:   https://<app-host>/u/0/?hasBeenRedirected=true
Replace: https://attacker.example/
# 访问会 302 的站内路径（例如不存在的 https://<app-host>/test123），窗口内出现 attacker.example 页面

# 2) 真实开放重定向链（无需改包）
https://<app-host>/accounts/ServiceLogin?continue=https://<cloud-host>/_ah/conflogin?continue=http://attacker.example/&service=ah
#   <app-host>/accounts/<path>            -> 302 -> https://<accounts-host>/<path>
#   <accounts-host>...ServiceLogin?continue=... -> 302 -> https://<cloud-host>/_ah/conflogin?continue=http://attacker.example/&service=ah
#   -> 302 -> http://attacker.example/    （Electron 窗口内渲染，仿冒登录页）
```

```text
# 3) 对照：浏览器（Web 版）打开同一链接，地址栏显示 attacker.example → 可见破绽；
#    Electron 窗口无地址栏 → 用户无从分辨
```

## 变体与关联

- 变体：外链默认走系统浏览器时，可找站点里「在本站内打开外链」的中转页（图片/预览/跳转页）或协议链接；若 Electron 站点本身存在 XSS，可进一步利用 Node 集成/预加载脚本升级为 RCE，见 [[web-generic-xss-electron-nodeintegration-renderer-rce]]、[[web-generic-xss-electron-contextisolation-webpack-require-escape]]、[[web-generic-xss-electron-ipc-curl-file-read-bot-cookie]]（原文未给出该升级链，仅作关联）。
- 关联：[[web-generic-open-redirect-nested-trusted-chain-bypass]]（嵌套参数与可信站 302 接力绕跳转校验）、[[web-generic-open-redirect-trusted-chain-terminal-js-injection-phishing]]（可信域多级跳转末端 JS 注入钓鱼）、[[web-generic-open-redirect-share-link-recursive-302-check-client-side-bypass]]（递归 302 校验的客户端绕过）；同一开放重定向在无地址栏桌面壳中的危害放大由本卡固化。
- 边界：应用对导航做域名白名单（will-navigate / setWindowOpenHandler 拦截非本站域）、窗口显式展示当前地址、开放重定向已修复时，此链不成立。

## 检测与防御

- 防御（桌面端）：主窗口对 will-navigate / 重定向校验目标 origin 必须是自身并禁止跳转外域；外链一律 shell.openExternal 交给系统浏览器；不直接加载不可信远程内容；开启 contextIsolation/sandbox；在窗口显式展示当前 origin。
- 防御（Web 侧）：修复开放重定向（continue 等回跳参数白名单/仅允许相对路径）；`/accounts/*` 路径前缀重定向不得接受任意路径。
- 检测：主窗口出现非自身域的导航日志；聊天里出现以本站域名开头却内嵌 continue=/url= 参数的链接；账号域出现指向云平台 `_ah/conflogin`/continue 链的跳转。
