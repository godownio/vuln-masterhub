---
id: web-generic-clickjacking-js-frame-busting-bypass-methods
title: 点击劫持遇 JS frame-busting 的绕过：onbeforeunload 挽留弹窗阻断 top.location 跳转、location 遮蔽/__defineSetter__ 重写、双层框架 parent.location 失效与 filter 正则 fuzz
type: scenario
domain: web
path: web/generic/clickjacking
technique: clickjacking-js-frame-busting-bypass
tags:
- web
- clickjacking
- iframe
- frame-busting
- onbeforeunload
- javascript
- bypass
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1470
  verified_at: '2026-12-21T13:32:06+08:00'
  notes: 已对照原文及 img05 核对：onbeforeunload 挽留文案与 IE 有效/Chrome 无效、location 遮蔽与 __defineSetter__ 重写（IE/Chrome 无效、部分 Safari 有效）、双层框架 parent.location（原文注明未实测）、filter/referrer 正则 fuzz 与移动子域遗漏、sandbox/security=restricted/document.designMode/OnBeforeUnload-204 等变体均与原文一致；原文未给受影响版本，未设 affected_versions。
url: /docs/web/generic/clickjacking/web-generic-clickjacking-js-frame-busting-bypass-methods/
draft: false
kb_aliases:
- frame-busting 绕过
- onbeforeunload 点击劫持
- top.location 重写 绕过
- location 遮蔽
- 双层框架 点击劫持
- JS 防御点击劫持 绕过
- __defineSetter__ location
---

## 一句话结论

当目标站点只用 JavaScript frame-busting（如 `if (top.location != location) top.location = self.location;`）防点击劫持、而没有 X-Frame-Options/CSP frame-ancestors 时，攻击者可在自己的页面用 `window.onbeforeunload` 返回挽留文案让浏览器在跳转时弹出「离开此页？」确认框（用户点「留在此页」即阻断跳转，原文称 IE 仍有效、Chrome 已无效），或用 `var location="clobbered"` / `window.__defineSetter__("location", function(){})` 遮蔽/重写 location（原文称 IE/Chrome 无效、部分 Safari 版本有效），或针对 `parent.location = self.location` 型防御用双层框架、针对 filter/referrer 正则与移动子域遗漏做 fuzz，使 frame-busting 失效后照常实施透明 iframe 点击劫持。

## 原理

- JS frame-busting 在被嵌入文档里执行，依赖 `top.location = self.location` 把顶层窗口导航走；任何让这次导航失败或被拦截的手段都使防御失效。
- **onbeforeunload 挽留**：恶意页先给 `window.onbeforeunload` 赋一个返回非空字符串的函数；当被嵌页面执行 `top.location = ...` 触发顶层导航时，浏览器弹出「确实要离开此页吗？此站点提示：<文案>」确认框（原文截图带「浏览5分钟有红包」）。用户点「留在此页」后导航取消，跳转不触发。原文指出 IE 仍有效，Chrome 已无效（做了规则处理）。
- **location 遮蔽/重写**：`var location = "clobbered"` 在攻击页全局定义同名变量遮蔽 `window.location`；`window.__defineSetter__("location", function(){})` 把 location 的 setter 换成空函数，使 `top.location = self.location` 赋值无效。原文测试在 IE/Chrome 上无效，某些版本 Safari 有效。
- **双层框架**：当防御写成 `if (top.location != location) { parent.location = self.location; }` 时，攻击者顶层页嵌自己的中间页（hacker.com），中间页再嵌受害页（example.com）；部分浏览器在第一次跳转后 `parent` 对象引用不变，防御逻辑落空（原文作者注明未实测）。
- **filter / referrer 正则 fuzz**：若防御是 `if (filter(top.location)) { top.location = self.location; }` 或后端按 Referer 正则匹配，匹配规则不严谨，可用大小写、特殊符号、编码等 fuzz 绕过；若主站 example.com 做了防御但功能相同的 m.example.com 没做，可直接嵌移动站。
- **禁用被嵌页 JS**：`<iframe sandbox>`（Chrome 仍能带 Cookie）或 IE 的 `security="restricted"`（IE 下同时不能带 Cookie，失去劫持意义）、IE/Firefox 的 `document.designMode`、借浏览器 XSS 过滤器规则禁用 iframe 内脚本等，也能让 JS 防御失效。
- 为什么只有 JS 防御会被绕：JS 防御在攻击者可控的页面/浏览器特性面前只是客户端逻辑；X-Frame-Options / CSP frame-ancestors 是浏览器层强制，无法用上述手法绕过。

## 触发条件

- 目标仅用 JS frame-busting，没有 `X-Frame-Options: DENY/SAMEORIGIN` 或 CSP `frame-ancestors`。
- 目标页可被跨站 iframe 嵌入，受害者已登录且敏感操作可由一次点击触发。
- 具体绕过手法受浏览器版本限制（原文测试时 onbeforeunload 仅 IE 有效、location 重写仅部分 Safari 有效；现代浏览器多数已修复）。

## 利用步骤

1. 确认目标防御是 JS：无 XFO/frame-ancestors，且页面有关键词 `top.location`、`parent.location`、`self.location` 的 frame-busting 脚本；抓包看响应头。
2. 在攻击页放透明 iframe 指向目标操作页（见关联基础卡），然后按目标防御写法选绕过：
   - 防御为 `if (top.location != location) top.location = self.location;` → 在攻击页先设 onbeforeunload 挽留：
     ```html
     <script>
       window.onbeforeunload = function() { return "浏览5分钟有红包"; };
     </script>
     <iframe src="http://www.example.com"></iframe>
     ```
     用户点「留在此页」后跳转被取消。
   - 或重写 location：
     ```html
     <script>var location = "clobbered";</script>
     <!-- 或 -->
     <script>window.__defineSetter__("location", function() {});</script>
     <iframe src="http://www.victim.com"></iframe>
     ```
   - 防御为 `parent.location = self.location` → 双层框架：顶层 `<iframe src='http://hacker.com/'>`，中间页 `<iframe src='http://example.com'>`。
   - 防御含 `filter(top.location)` 或 Referer 正则 → 对匹配串 fuzz（大小写/特殊符号/编码），或改嵌未做防御的移动子域 `m.example.com`。
   - 目标允许被某站点嵌套（检查 top.location 白名单）而该站点自身无防御 → 先嵌该站点页再间接嵌目标。
3. 用 `<iframe sandbox="allow-scripts allow-forms">` 等去掉 top-navigation 权限，使 frame-busting 的顶层跳转失效（Chrome 下被嵌页仍可带 Cookie）。
4. 绕过成功后按透明 iframe 覆盖完成诱骗点击。

## PoC

```html
<!-- 方式一：onbeforeunload 挽留（原文：IE 有效，Chrome 已无效） -->
<script>
  window.onbeforeunload = function() { return "浏览5分钟有红包"; };
</script>
<iframe src="http://www.example.com"></iframe>

<!-- 方式二：location 遮蔽 / setter 重写（原文：IE/Chrome 无效，部分 Safari 有效） -->
<script>var location = "clobbered";</script>
<!-- <script>window.__defineSetter__("location", function() {});</script> -->
<iframe src="http://www.victim.com"></iframe>

<!-- 方式三：双层框架（针对 parent.location = self.location 型防御） -->
<!-- 顶层： --> <iframe src="http://hacker.com/middle.html"></iframe>
<!-- middle.html： --> <iframe src="http://example.com"></iframe>

<!-- 方式四：sandbox 去掉顶层导航权限，压制 top.location 跳转 -->
<iframe sandbox="allow-scripts allow-forms allow-same-origin" src="http://www.example.com"></iframe>
```

说明：示例域名均为占位。原文作者对多数手法注明在测试时的 Chrome/IE 新版上无法复现（浏览器已修复），仅在旧浏览器/特定版本有效。

## 变体与关联

- 关联 `[[web-generic-clickjacking-transparent-iframe-ui-redress]]`：基础透明 iframe 点击劫持（含 sandbox 压制 frame-busting 的一句说明），本卡是其「JS 防御绕过」展开。
- 关联 `[[web-generic-clickjacking-scaled-iframe-same-cursor-multi-step]]`：放大 iframe 同坐标多步点击。
- 关联 `[[web-generic-clickjacking-allow-from-hijacked-subdomain]]`：X-Frame-Options ALLOW-FROM 白名单被可劫持子域绕过。
- 关联 `[[web-generic-clickjacking-sameorigin-ancestor-check-embed-widget-bypass]]`：SAMEORIGIN 只比对顶层 frame 的中介层绕过。
- 变体：OnBeforeUnload-204 冲刷（把 onbeforeunload 改成反复向 204 页面提交 location 以取消原跳转，无需用户交互，原文称 IE7/IE8/Chrome/Firefox 均存在）；利用浏览器 XSS 过滤器规则禁掉 iframe 内脚本；`document.designMode` 开启后禁 JS（cookies 仍发送）；用户/插件直接禁用 JS。
- 边界：目标返回 X-Frame-Options 或 CSP frame-ancestors 时，上述 JS 层手法全部无效；现代浏览器已修复 onbeforeunload 自定义文案与 location 重写等行为。

## 检测与防御

- 防御必须用浏览器层机制：`X-Frame-Options: DENY/SAMEORIGIN` 与 `Content-Security-Policy: frame-ancestors 'none'|'self'|白名单`；不要只依赖 JS frame-busting。
- 若必须用 JS 辅助：先把页面 `body { display: none; }` 隐藏，`if (self == top)` 才显示，否则 `top.location = self.location`（被 hook/禁用时页面保持空白），并配合多因素认证保护敏感操作。
- 检测：`Sec-Fetch-Dest: iframe` 且 `Sec-Fetch-Site: cross-site` 的请求；CSP frame-ancestors 违规报告；被多级/超大 iframe 嵌套的异常来源。
