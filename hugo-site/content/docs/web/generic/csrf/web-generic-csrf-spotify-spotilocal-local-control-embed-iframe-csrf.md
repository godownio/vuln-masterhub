---
id: web-generic-csrf-spotify-spotilocal-local-control-embed-iframe-csrf
title: Spotify 本地控制服务（spotilocal.com→127.0.0.1）跨站调用：任意网页嵌入官方 embed 播放器 iframe 并绝对定位放大到 1000×1000 盖在假按钮上，诱导点击后播放器即带用户 OAuth token 向本机控制服务发“播放”指令
type: scenario
domain: web
path: web/generic/csrf
technique: spotify-spotilocal-embed-iframe-local-control-csrf
tags:
- web
- csrf
- localhost
- clickjacking
- iframe
- oauth
- spotify
- local-service
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1380
  verified_at: '2026-12-18T21:42:27+08:00'
  notes: 已对照原文及图02-05核对：spotilocal.com→127.0.0.1、官方 embed 播放器带认证 token 向本机控制服务发播放指令、opacity 0.05→label/裁边→position:absolute 1000x1000 iframe 的点击诱导过程、#playbutton 80x80 border-radius:40px、2016 年演示播放 Rick Astley、文章称后被修复与 Spotify 回应设计如此，均与原文一致；原文未给版本号。
url: /docs/web/generic/csrf/web-generic-csrf-spotify-spotilocal-local-control-embed-iframe-csrf/
draft: false
kb_aliases:
- Spotify 本地控制服务 CSRF
- spotilocal.com 127.0.0.1
- Spotify embed iframe 点击劫持
- 嵌入官方播放器 iframe 控制本机 Spotify
- 本地 web 服务 跨站调用
- Spotify 播放控制 跨站
---

## 一句话结论

Spotify 桌面客户端在本机运行 web 控制服务（正常时 `spotilocal.com` 解析到 `127.0.0.1`），官方 embed 播放器页面在第三方站点被 iframe 嵌入后，用户点击播放会带着其 OAuth token 向 `spotilocal.com` 发请求、控制本机客户端；攻击者网页只需嵌入官方 embed 播放器 iframe，用绝对定位放大到 1000×1000（或低不透明度）盖在假按钮上，诱导一次点击，就能跨站让受害者的 Spotify 播放指定曲目（文章称该行为后被修复）。

## 原理

- **本地控制服务**：Spotify 桌面客户端在本地提供 web 控制服务；`spotilocal.com` 这个域名实际指向 `127.0.0.1`（本机），带用户认证 token 的请求可以控制客户端播放。HTTP 层由客户端内嵌的证书保护（见关联卡：`*.spotilocal.com` 通配符证书私钥被内置在每个客户端）。
- **官方 embed 组件是“已授权的跨站代理”**：Spotify 的本地服务允许像 Twitter 这样的第三方站点嵌入其小部件（`https://open.spotify.com/embed/track/<id>` 之类的 embed 页面）；当用户在这些页面点播放按钮时，会向本机 `spotilocal.com` 发消息（文章原话：“这个播放器会带着认证 token 给 spotilocal.com 会发送一个神秘请求：请给我播放 …”）。跨站授权是官方设计的一部分，所以攻击者不需要 DNS 劫持、不需要拿到 token，只要一个页面。
- **点击诱导（点击劫持式）**：直接在伪造页面插入元素会暴露；攻击者改为嵌入 iframe（先把 opacity 设成 0.05 试试，后用 `<label>`、裁边、把 embed 播放器 iframe 用 `position:absolute; top:0; left:0; width:1000px; height:1000px` 铺满并盖在自己的假按钮上），用户以为自己点的是页面按钮，实际点到的是 Spotify embed 播放器的播放控件。
- **效果**：受害者的 Spotify 账号在任意受支持设备（包括同一局域网下的设备）上播放攻击者指定曲目；文章 2016 年的演示把按钮做成了“播放 Rick Astley”。
- **边界**：需要受害者本机已安装并登录 Spotify 桌面客户端；作者描述时该问题已被修复（他说“这个软件已经修复了这个漏洞”），Spotify 当时回应“这是产品本身的设计”。

## 触发条件

- 受害者本机运行并登录了受影响版本的 Spotify 桌面客户端（本地控制服务可用）。
- 受害者访问攻击者页面并发生一次点击（点击对象是覆盖在页面上的 embed iframe）。
- 目标版本仍允许任意站点嵌入 embed 播放器并由其向本地服务发控制请求（文章演示的 2016 年版本）。

## 利用步骤

1. 确认受害者环境：本机有 Spotify 客户端在运行，`spotilocal.com`→127.0.0.1 的本地控制服务可达。
2. 构造攻击页面：放一个假按钮/诱饵，嵌入 `https://open.spotify.com/embed/track/<曲目 ID>` 的 iframe。
3. 给 iframe 设置 `position: absolute; top: 0; left: 0; width: 1000px; height: 1000px; border: 0;` 并用 `opacity` 调透明度，再配合 `<label>` 等元素裁切/对齐，使其可视区域正好落成假按钮（或反过来让 iframe 的播放控件盖在假按钮上）。
4. 受害者点击 → 浏览器执行 embed 页面脚本，向 `spotilocal.com`(127.0.0.1) 发带 token 的控制请求 → 本机 Spotify 播放指定曲目。
5. 变体：不需要 DNS 劫持或账号凭据；受害者的设备会被“远程点歌”。

## PoC

原文未给完整 HTML，只给了截图里的关键样式（DevTools 所见）：

```html
<!-- 嵌入官方 embed 播放器 iframe（原文截图为 open.spotify.com/embed/track/<id>?utm_source=generator&theme=0） -->
<iframe src="https://open.spotify.com/embed/track/<TRACK_ID>?utm_source=generator&theme=0"
        allow="autoplay; clipboard-write; encrypted-media; fullscreen; picture-in-picture"></iframe>
```

```css
iframe[src] {
  opacity: 1;          /* 文中先试过 opacity: 0.05，再“反转” */
  border: 0;
  position: absolute;
  top: 0;
  left: 0;
  width: 1000px;
  height: 1000px;
}
/* 页面自己的假按钮（DevTools 里 #playbutton）：80×80、border-radius:40px、
   圆形背景图；或用 <label> 把 iframe 裁成只看得到播放控件 */
```

说明：文章称 2016 年 8 月做过可点击演示，截图停在 DevTools 样式面板，未附最终页面完整代码。

## 变体与关联

- 同一信任模型的另一面：`*.spotilocal.com` 通配符证书私钥内置在客户端 → 配合 DNS 劫持可 MITM 截 OAuth token，见 [[web-generic-oauth-spotify-spotilocal-shared-wildcard-cert-private-key-dns-hijack-token]]。
- 通用点击劫持/透明 iframe 覆盖：[[web-generic-clickjacking-transparent-iframe-ui-redress]]、[[web-generic-clickjacking-scaled-iframe-same-cursor-multi-step]]。
- 其它“任意网页打 localhost 服务”的同类卡：[[web-generic-csrf-uebersicht-localhost-run-shell-command-text-plain-form]]、[[web-generic-csrf-rclone-rc-config-create-command-exec]]、[[web-generic-xss-xhr-localhost-ip-allowlist-bypass-rce]]。
- 变体：凡是“官方可嵌入组件（widget/iframe）被浏览器自动授权访问本机服务”的场景（本地播放器、本地支付终端、本地助手），都可用 iframe 覆盖做 confused-deputy 调用。

## 检测与防御

- 本地服务：校验请求 `Origin` 必须来自自身域；对控制类请求要求用户显式手势或一次性 nonce；不要把“官方 embed 页面”当作可信来源。
- 产品侧：限制 embed 播放器对本地控制服务的调用；对本地控制接口的跨站请求提示或拒绝。
- 检测/防护：客户端屏蔽第三方 iframe 覆盖（frame-ancestors 仅允许官方域）；用户侧只在不访问不可信页面的浏览器里开客户端控制服务。
