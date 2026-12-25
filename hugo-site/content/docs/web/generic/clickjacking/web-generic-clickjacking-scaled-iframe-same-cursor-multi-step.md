---
id: web-generic-clickjacking-scaled-iframe-same-cursor-multi-step
title: 点击劫持放大 iframe 同坐标多步点击：iframe 绝对定位并 scale 50 倍平移，把两步交互压成原地连续点击
type: scenario
domain: web
path: web/generic/clickjacking
technique: scaled-iframe-same-coordinate-multi-step-clickjacking
tags:
- clickjacking
- ui-redress
- iframe
- scale
- multi-step
- xss
- x-frame-options
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1278
  verified_at: '2026-12-14T23:26:31+08:00'
  notes: 已对照原文与16张图核对：无 X-Frame-Options 可嵌入、黑 DIV 覆盖对比方案、绝对定位 iframe 并缩放 50 倍平移使两次点击落同一光标坐标的演示与原文一致；PoC 坐标为示意值已在卡内注明；在线服务无版本，未设置 affected_versions。
url: /docs/web/generic/clickjacking/web-generic-clickjacking-scaled-iframe-same-cursor-multi-step/
draft: false
kb_aliases:
- iframe 缩放点击劫持
- 同坐标连续点击
- 多步点击劫持
- 点击劫持组合存储型 XSS
- iframe 平移对齐
---

## 一句话结论

当目标页未设 `X-Frame-Options`、且完成一次攻击需要在页内不同位置连续点击两次（如先展开“图层”面板、再点“下载 KML”链接）时，攻击者可把 iframe 绝对定位并 `transform: scale(50)` 放大，第一次点击后仅平移 iframe，让第二个目标元素落到同一个屏幕坐标——受害者在原地连点两次即可完成两步操作，无需移动光标；跨域只能阻止读取 iframe 内容，阻止不了父页调整它的位置和尺寸。

## 原理

- **嵌入与点击派发**：目标页允许跨域 iframe 时，同源策略只限制父页读取 iframe 文档，不限制父页设置 iframe 的 `position`/`left`/`top`/`transform`；鼠标点击按视觉坐标参与命中测试，会直接派发给 iframe 内对应元素。
- **多步操作的难点**：本例触发链需要两次点击：先展开 Layers 面板，再点面板里的“Download KML”链接（链接上存有 `javascript:` URI）。两次点击目标在页面上位置不同；经典透明覆盖每次都要把诱饵/覆盖层移动到新位置，受害者必须移动鼠标，交互可疑且容易失败。
- **缩放 + 平移**：把 iframe 用 `transform: scale(50)`（`transform-origin: 0 0`）放大，再用 `left/top` 平移。若 iframe 内目标元素坐标为 `(tx,ty)`，要让它出现在屏幕坐标 `(X,Y)`，只需 `left = X - 50*tx`、`top = Y - 50*ty`。放大后整页被极大地“取景”，目标元素可以精确铺到固定光标位置。
- **第一次点击后换目标**：第一次点击命中的是“图层”标签，面板展开后，攻击者脚本（定时器、父页交互或按固定节奏）只修改 iframe 的平移量，把“Download KML”链接移到同一屏幕坐标；受害者原地再点一次，即触发链接上的存储型 XSS/敏感操作。
- **为什么成立**：点击是真实用户输入，应用的会话、CSRF 防护均正常通过；攻击者不需要知道 iframe 内发生了什么，只需要预先测量的布局坐标和一次平移；放大 50 倍使小范围平移即可切换完全不同的 UI 元素，且目标按钮在视觉上被放大到占满诱饵区域，降低对精度要求。
- **与覆盖层方案对比**：把黑色 DIV 盖在目标位置、检测点击后移动 DIV 也可行，但仍依赖用户跟随移动或覆盖层拦截；缩放 iframe 方案让用户完全不移动光标，更隐蔽。

## 触发条件

- 目标页可跨域嵌入：无 `X-Frame-Options`，或 CSP 未设置 `frame-ancestors`（原文中同一站点不同响应头有/无 XFO 的对比即针对这一点）。
- 目标操作需要两次及以上点击，第二步元素在第一步完成前不可见或位置不同（折叠面板、弹窗、选项卡后的链接等）。
- 第二次点击能造成实际危害：客户端漏洞（javascript: URI 链接、Self-XSS 表单）、敏感操作按钮或授权确认。
- 目标页面布局在受害者视口下可预测，攻击者可按屏幕尺寸校准坐标。

## 利用步骤

1. 检查目标页响应头：无 `X-Frame-Options`/`frame-ancestors`；确认可被 iframe 嵌入。
2. 在攻击页放 iframe 指向目标页，CSS 绝对定位并 `transform: scale(50); transform-origin: 0 0;`。
3. 用 `place(tx, ty)` 把第一个目标（“图层”标签）平移到诱饵/固定光标坐标 `(40,40)`。
4. 诱导受害者点击一次，展开图层面板；随后脚本平移 iframe，把“下载 KML”链接放到同一坐标。
5. 受害者原地再点一次，点击命中链接，触发其上 `javascript:` URI（或完成任意两步敏感操作）。
6. 若需要多次切换，继续按状态机平移 iframe 即可；演示中还可用黑色 DIV 覆盖检测点击后移动覆盖层。

## PoC

```html
<style>
  #target { position: absolute; border: 0; transform-origin: 0 0; transform: scale(50); }
</style>
<iframe id="target" src="https://victim.example/published/map"></iframe>
<script>
  const f = document.getElementById('target');
  // 把 iframe 内坐标 (tx,ty) 的元素放到屏幕 (40,40)
  const place = (tx, ty) => {
    f.style.left = (40 - 50 * tx) + 'px';
    f.style.top  = (40 - 50 * ty) + 'px';
  };
  place(2, 3);                    // 步骤1：「图层」标签坐标（示意值，需按目标实测）
  setTimeout(() => place(4, 9), 1500); // 步骤2：平移后「Download KML」链接占据同一坐标
</script>
```

坐标均为示意：实际利用先在攻击者环境测量目标页元素位置，再按 `X - 50*tx` 计算平移量；点击进入 iframe 后父页无法读取其状态，切换时机用定时器或父页交互近似。原文现场演示以 50 倍缩放 iframe，点击时先到“图层”选项卡、随后移到带 payload 的链接上，验证两步点击均落在同一光标位置。

## 变体与关联

- 变体：`double-clickjacking`（第一次点击移动覆盖层，第二次完成操作）、`cursorjacking`（让目标页跟随鼠标，使任意位置点击都命中目标）；不放大 iframe 而直接平移覆盖层 div。
- 基础手法见 [[web-generic-clickjacking-transparent-iframe-ui-redress]]；本卡差异是用缩放取景 + 坐标换算把多步交互压到同一光标位置，用于武器化“需要两次点击才能触发”的客户端漏洞。
- 关联：[[web-generic-xss-client-side-url-protocol-check-bypass-kml-download-href]]（被劫持的两步：展开图层→点击存有 `javascript:` URI 的下载链接）。
- 与 [[web-generic-clickjacking-clipboard-hijack-self-xss]] 的区别：那张卡用剪贴板劫持解决 Self-XSS 的投递，本卡解决“多步点击且目标位置不同”的投递。

## 检测与防御

- 对不被允许嵌入的页面返回 `X-Frame-Options: DENY/SAMEORIGIN` 与 CSP `frame-ancestors 'none'/'self'`；对敏感操作增加二次确认/重认证，使单点连击无法完成。
- 检测：服务端日志出现 `Sec-Fetch-Dest: iframe` 且 `Sec-Fetch-Site: cross-site` 的敏感页面请求；CSP 违规报告；同一会话在极短时间内对页面不同区域连续点击且坐标一致。
- 加固：不要在链接中渲染 `javascript:` 等伪协议（见关联 XSS 卡）；对点击来源页面做 referrer 校验仅作辅助，不能替代 XFO/CSP。
