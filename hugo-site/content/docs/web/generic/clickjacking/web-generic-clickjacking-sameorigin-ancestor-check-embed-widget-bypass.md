---
id: web-generic-clickjacking-sameorigin-ancestor-check-embed-widget-bypass
title: 'X-Frame-Options: SAMEORIGIN 只比对顶层 frame：借同源可嵌入组件（链接预览 player card）作中介层，套嵌同源敏感页（OAuth 授权页）实施点击劫持'
type: scenario
domain: web
path: web/generic/clickjacking
technique: sameorigin-ancestor-check-embed-widget-clickjacking-bypass
tags:
- web
- clickjacking
- x-frame-options
- iframe
- sameorigin
- ui-redress
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1458
  verified_at: '2026-12-21T06:02:06+08:00'
  notes: 已对照原文及截图核对：X-Frame-Options SAMEORIGIN 只比顶层 frame（bug 725490）、同源可嵌入 player card 作中介层套嵌同源 OAuth 授权页、onblur 检测点击与播放视频遮掩、Chrome/Firefox 已改为检查全部 frame 祖先——均与原文一致。卡内无具体厂商/社交平台名。
url: /docs/web/generic/clickjacking/web-generic-clickjacking-sameorigin-ancestor-check-embed-widget-bypass/
draft: false
kb_aliases:
- SAMEORIGIN 祖先检查绕过
- X-Frame-Options 绕过 同源 iframe 中介
- frame ancestor 只比顶层
- 同源嵌入组件 点击劫持
- player card 点击劫持
- 嵌套 iframe 绕过 SAMEORIGIN
---

## 一句话结论

老实现对 `X-Frame-Options: SAMEORIGIN` 只把"顶层 frame"与目标页比对：只要最外层页面与目标同源就放行，不管中间夹着谁的 iframe。许多站点又有"同源内嵌自定义内容"的组件（如社交平台抓取链接 meta 后把攻击者指定的 player URL 直接 iframe 进站内时间线）——攻击者把恶意页放进这一层同源 iframe，再由它 iframe 目标站敏感页（如 OAuth 授权页），SAMEORIGIN 检查通过（顶层同源），敏感页就被吃掉了点击。Chrome、Firefox 后来改为检查全部 frame 祖先（与 CSP `frame-ancestors 'self'` 对齐）。

## 原理

- X-Frame-Options 语义：`DENY` 禁止嵌入；`SAMEORIGIN` 只允许同源页面嵌入；`ALLOW-FROM` 指定来源。CSP Level 2 的 `frame-ancestors` 取代它。
- 缺陷：`SAMEORIGIN` 的旧实现只把嵌入页与顶层 frame 比对一次（Mozilla bug 725490 记录的问题）。当存在"同源可嵌入任意内容"的组件时，可构造 顶层页面（目标站，同源）→ 同源组件 iframe（内含攻击者页面）→ 目标站敏感页 的三层嵌套：顶层与目标同源，检查通过；但真正的直接父级是攻击者控制的节点。
- 同源可嵌入组件的典型来源：社交平台的链接预览/player card——发一条带链接的帖子，平台抓取链接页 meta，按 Open Graph 里的 player URL 把该 URL 直接 iframe 进时间线（iframe origin 是平台自身，内容却是攻击者指定的 URL）。
- 攻击者在自己的 player 页里再 iframe 平台的敏感页（如 OAuth 授权页），在授权按钮上盖假按钮诱导点击 → 授权完成，授权对象/范围可由攻击者挑选。
- 修复：Chrome、Firefox 改为对所有 frame 祖先做同源检查，等价于 `frame-ancestors 'self'`；只比顶层的实现仍可绕。
- 点击确认技巧：主窗口用 `window.onblur` 检测点击——点进 iframe 会触发焦点事件；再配合"播放视频"等反馈掩盖点击劫持的迹象。

## 触发条件

- 目标站敏感页（如 OAuth 授权页）只靠 `X-Frame-Options: SAMEORIGIN` 防护，且浏览器实现只比对顶层 frame（未修版本）。
- 目标站存在同源组件允许嵌入攻击者可控内容（player card / 自定义 iframe / 用户内容渲染等）。
- 受害者已登录目标站（授权页无需重新认证）。
- 攻击者可诱导受害者访问顶层页面（平台上的帖子/时间线）。

## 利用步骤

1. 在平台发帖（带链接），链接页的 Open Graph meta 里指定 player URL 为攻击者页面。
2. 平台抓取后在时间线 iframe 里加载攻击者页面（该 iframe 同源于平台）。
3. 攻击者页面里 iframe 平台敏感页（OAuth 授权页），铺透明覆盖层/假按钮诱导点击"授权"。
4. 用户在平台域名（顶层）上点击 → 浏览器按顶层同源放行 SAMEORIGIN → 授权动作完成（授权给攻击者的 app）。
5. 用 `window.onblur` 检测用户已点进 iframe，随后播放视频/弹提示遮掩。

## PoC

```html
<!-- 攻击者 player 页（被平台以同源 iframe 嵌入） -->
<iframe src="https://<platform>/oauth/authorize?client_id=<attacker_app>&response_type=code&..."
        style="opacity:0.01;position:absolute;width:100%;height:100%"></iframe>
<button style="position:relative;z-index:-1">点击继续</button>
<script>
  // 点进 iframe 会让顶层窗口失焦，可借 onblur 确认“已点中”
  window.onblur = function(){ /* 播放视频/切换画面遮掩 */ };
</script>
```

（顶层页面为平台时间线，平台同源 iframe 中加载本页，本页再嵌 OAuth 授权页；示意，参数以平台 OAuth 为准。）

## 变体与关联

- 变体：其他"同源可嵌入任意内容"的组件（评论预览、自定义 iframe widget、用户可编辑的 embed 区块）同样可作中转层。
- 关联：[[web-generic-clickjacking-transparent-iframe-ui-redress]]（通用点击劫持）、[[web-generic-clickjacking-one-tap-login-widget-identity-leak]]（本文另一条登录 widget 点击劫持）、[[web-generic-clickjacking-allow-from-hijacked-subdomain]]（ALLOW-FROM 白名单绕过）。
- 边界：浏览器已改为检查全部 frame 祖先（Chrome、Firefox 在原文写作时已修）即失效；平台组件对 player URL 有白名单或要求同源也会断掉中转。

## 检测与防御

- 站点：用 CSP `frame-ancestors 'self'` 并确保按全部祖先执行；审计站内"把用户可控 URL 嵌入同源 iframe"的组件。
- 检测：时间线/组件内 iframe 嵌套了同站敏感页（OAuth 授权页）；点击后立刻 window blur 等异常页面行为。
- 审计：梳理所有同源 iframe 嵌入用户可控 URL 的渲染点。
