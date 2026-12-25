---
id: web-generic-xss-csp-allowlist-paypalobjects-jquery-youtube-gadget
title: CSP allowlist 绕过：白名单域旧版 jQuery 与 youtube.js DOM XSS gadget，配合 unsafe-eval 脚本转换执行
type: scenario
domain: web
path: web/generic/xss
technique: csp-allowlist-legacy-jquery-gadget-unsafe-eval
tags:
- xss
- csp
- csp-bypass
- jquery
- allowlist
- gadget
- unsafe-eval
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V897
  verified_at: '2026-11-17T08:35:14+08:00'
  notes: 已对照 content.md 全文与 3 张图核对：原文 CSP script-src 的 nonce/'self'/https://*.paypal.com/https://*.paypalobjects.com/'unsafe-inline'/'unsafe-eval' 组合、block-all-mixed-content、Burp scope 仅 HTTPS、Bootstrap 3.4.1 无合适 gadget、按 /c979.../js/lib/ 路径搜到 youtube.js 及其 $(".youtube-player").each 与 attr("data-id") 拼接、jquery-2.2.4.min.js+youtube.js 白名单加载、data-id 双重 HTML 编码、简化向量等均与卡内一致。nonce 存在时 unsafe-inline 被忽略、host allowlist 脚本不受 nonce 限制为规范正确表述。原文未写受影响版本，未设 affected_versions。dedup 最高非自身候选为同源 JSONP/staged-eval 等 CSP 卡（绕过原语不同，related/new），dup-scan 无涉及本篇 pair。未验证点：未在真实 PayPal 资产复测。
url: /docs/web/generic/xss/web-generic-xss-csp-allowlist-paypalobjects-jquery-youtube-gadget/
draft: false
kb_aliases:
- CSP 白名单绕过
- 允许列表 CSP bypass
- paypalobjects jQuery gadget
- youtube.js DOM XSS
- unsafe-eval jQuery 脚本转换
- CSP allow list 第三方库滥用
---

## 一句话结论

当 CSP 的 `script-src` 用允许列表放行了第三方域（如 `*.paypalobjects.com`）且包含 `'unsafe-eval'` 时，只要该域托管了旧版 jQuery 与任何把属性值拼进 jQuery 调用的自研脚本（原文为 `youtube.js`），攻击者就能在注入点加载这些白名单脚本并借其 DOM XSS gadget 执行任意 JS；更进一步，`'unsafe-eval'` 让 jQuery 把注入的 `<script>` 直接转换执行，无需任何外部 gadget 即可绕过 CSP。

## 原理

- **CSP 配置分析**：原文 PayPal 的 `script-src` 为 `'nonce-...' 'self' https://*.paypal.com https://*.paypalobjects.com 'unsafe-inline' 'unsafe-eval'`。带 nonce 时 `'unsafe-inline'` 实际被忽略，注入的内联脚本不能直接执行；但允许列表中的 `*.paypalobjects.com`/`*.paypal.com` 是可直接加载脚本的，且 `'unsafe-eval'` 允许 `eval`/`Function`——两者叠加就是绕过面。
- **第三方白名单域 = 脚本执行原语**：白名单域上托管的每个 JS 文件都被 CSP 信任。若其中存在老版本库或带 DOM XSS 的自研脚本，攻击者只需注入 `<script src=白名单域/...>` 即可获得执行环境。原文在 Burp scope（仅 HTTPS，因 `block-all-mixed-content`）内浏览并搜索代理历史中的 JS 资产：AngularJS 不可用、Bootstrap 3.4.1 未找到合适 gadget，转而按库路径模式（如 `/c979.../js/lib/`）搜索自研脚本，发现 `youtube.js`。
- **youtube.js 的 DOM XSS gadget**：该脚本用 `$(".youtube-player").each(...)` 遍历元素，并把元素属性拼进 jQuery 调用：`../' + $(this).attr("data-id") + '.jpg"`。因此只要页面上存在 `class="youtube-player"` 且 `data-id` 为恶意 jQuery vector 的元素，属性值就会进入 jQuery 的 HTML/选择器解析路径执行脚本。两个脚本都从白名单域加载，天然满足 CSP。
- **'unsafe-eval' 的作用**：jQuery 对 HTML 字符串中的 `<script>` 通过 globalEval（内部用 eval/Function）执行，CSP 没有 `'unsafe-eval'` 时这一步被拦截；有 `'unsafe-eval'` 时 jQuery 就是现成的 CSP 绕过器。原文据此把整条链简化为：原始 jQuery 选择器注入点直接吞入 `<script>`，由 jQuery 转换并执行。
- **结论**：允许列表策略在页面引入大量第三方/自研脚本时并不安全——任何被信任域上的旧库或 DOM XSS 都会成为绕过原语；修复 XSS 根因比依赖 CSP 更可靠。

## 触发条件

- CSP `script-src` 使用允许列表放行第三方域（或 `'self'` 下存在可控 JS 托管），且包含 `'unsafe-eval'`（或存在其他可用的脚本执行 sink）。
- 白名单域上存在旧版库或带 DOM XSS 的脚本（原文为 jQuery 2.2.4 与 `youtube.js`），其 gadget 可被页面元素/属性触发。
- 攻击者已有一个 HTML 注入点或 DOM XSS sink（原文为 jQuery 选择器 polyglot，见关联卡），可以向页面注入 `<script src=白名单域/...>` 与触发元素。
- 页面允许加载白名单域脚本（nonce 不会阻止 host allowlist 来源的脚本；无 SRI/路径限制）。

## 利用步骤

1. 获取并分析目标 CSP：列出 `script-src` 的允许列表域、是否存在 `'unsafe-eval'`/`'unsafe-inline'`/nonce，判断是否可用外层注入 + 白名单脚本执行。
2. 在 Burp 中把白名单域加入 scope（仅 HTTPS），浏览站点收集代理历史，搜索旧库（AngularJS、Bootstrap 等）与被信任域上的自研 JS。
3. 审计候选脚本中的 DOM XSS sink：原文在 `youtube.js` 找到 `$(this).attr("data-id")` 拼接进 jQuery 调用的 gadget。
4. 构造注入：先用 `<iframe srcdoc>` 承载脚本（DOM 注入的 `<script>` 不直接执行，srcdoc 会二次解析），srcdoc 内加载白名单域的 jQuery 2.2.4 与 `youtube.js`，再放入触发元素：
   `<div/class=youtube-player data-id='&quot;><script>alert(document.domain)//'>`
   注意 srcdoc 会解码一层 HTML、data-id 在渲染时再解码一层，引号需双重 HTML 编码，才能让 jQuery 收到真正的 `"` 并执行。
5. 验证：payload 触发后弹出 `alert(document.domain)`（原文在 developer.paypal.com 上实际弹窗），完成 CSP 绕过。
6. 简化（无需外部 gadget）：若页面本身的注入点就是 jQuery 选择器 sink，且 CSP 有 `'unsafe-eval'`，直接注入 `<script>` 让 jQuery 转换执行，如 `input[value='\">\<script>alert(1)//>\"']`。

## PoC

完整的 CSP bypass（srcdoc 内加载白名单脚本 + youtube.js gadget；原文向量，HTML 编码按层处理）：

```html
<iframe srcdoc="
<script/src=https://www.paypalobjects.com/web/res/28f/c979c6f780cc5b37d2dc068f15894/js/lib/jquery-2.2.4.min.js></script>
<script/src=https://www.paypalobjects.com/web/res/28f/c979c6f780cc5b37d2dc068f15894/js/lib/youtube.js></script>
<div/class=youtube-player data-id='&quot;><script>alert(document.domain)//'></div>
"></iframe>
```

简化向量（'unsafe-eval' + jQuery 直接转换脚本）：

```text
input[value='\">\<script>alert(1)//>\"']
```

## 变体与关联

- 关联：注入与 polyglot 构造本身见 [[web-generic-xss-jquery-selector-polyglot-attribute-escape-dom-xss]]；原文先用 polyglot 打通 DOM XSS，再用本卡的 CSP bypass 使其执行。
- 对比 [[web-generic-xss-csp-self-jsonp-callback-bypass]]（同源回调反射脚本）、[[web-generic-xss-csp-self-uploaded-js-same-origin-script]]（同源上传 JS）、[[web-generic-xss-csp-unsafe-eval-name-externalized-staged-eval]]（unsafe-eval 下分段取 eval）：本卡的绕过原语是「白名单第三方域 + 旧库/自研脚本 gadget」，不依赖同源上传或分段求值，触发条件与 PoC 不同。
- 变体：白名单域为 CDN/对象存储时，若可上传 JS 或存在旧版本库（带已知 gadget 的 AngularJS/Bootstrap/jQuery 插件），按同一思路构造。
- 边界：CSP 无 `'unsafe-eval'`、白名单域无可用 gadget、脚本启用 SRI/严格路径校验、或 nonce+strict-dynamic 收窄到可信脚本时，该绕过不成立。

## 检测与防御

- 防御：CSP 不启用 `'unsafe-eval'`/`'unsafe-inline'`，使用 nonce/hash + `strict-dynamic` 收窄脚本来源；允许列表尽量不用，必须使用时限定精确路径并加 SRI。
- 防御：审计白名单域上托管的旧版库与自研脚本，移除 DOM XSS（如把属性值当 HTML 拼接的 jQuery 用法）；及时升级/替换过期库。
- 防御：修复 XSS 根因而不依赖 CSP——原文建议即使 XSS 尚未绕过 CSP 也应修复，以防第三方 script gadget 把危害放大。
- 检测：CSP 违规报告中出现对白名单域旧库（如 jquery-2.2.4.min.js、youtube.js）的异常加载与后续内联执行；页面加载与业务无关的 srcdoc iframe、`youtube-player`/`data-id` 等可疑元素；代理/日志中出现 `data-id=` 携带 `<script>`、`&quot;` 双重编码的请求。
