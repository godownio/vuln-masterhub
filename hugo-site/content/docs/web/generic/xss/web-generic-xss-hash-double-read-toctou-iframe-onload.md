---
id: web-generic-xss-hash-double-read-toctou-iframe-onload
title: 'location.hash 二次读取的 TOCTOU XSS：先用白名单值过校验，再借 iframe onload 在 setTimeout 回调前把 hash 换成 javascript: 伪协议'
type: scenario
domain: web
path: web/generic/xss
technique: hash-double-read-toctou-iframe-onload
tags:
- xss
- dom-xss
- location-hash
- settimeout
- iframe
- onload
- toctou
- javascript-uri
- race
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1241
  verified_at: '2026-12-14T10:21:44+08:00'
  notes: '已对照原文全文与26张图核对：白名单校验 location.hash 后 setTimeout 回调再次读取并赋 location、iframe onload 先于定时器触发、fragment-only 导航不重载文档、默认 delay 0 实际最小 4ms 与实测约 59ms、onload 与 5s 定时器顺序实验（step1-3→load iframe finished→step4）、时间估算解法与超长 hash 无效结论均一致。卡内已将原题白名单域名泛化为 trusted.example 并去除题目/活动名称，符合规范。dedup 重跑 top 候选均 related（隐式全局白名单、javascript: 导航 sink、opener 时序等非同链）。文章为题目题解，未标注受影响版本，未设 versions。PoC 未本机复跑；frontmatter 无 sources/source_url。'
url: /docs/web/generic/xss/web-generic-xss-hash-double-read-toctou-iframe-onload/
draft: false
kb_aliases:
- hash 二次读取
- hash 校验绕过
- location.hash 竞态
- iframe onload 改 hash
- setTimeout 前改锚点
- hash TOCTOU
- javascript 伪协议导航
---

## 一句话结论

当页面先用 `location.hash` 做白名单校验、随后又在 `setTimeout` 回调里**重新读取** `location.hash` 并赋给 `location` 时，两次读取之间存在时间窗：攻击者让第一次读到白名单域名通过校验，再利用 iframe 的 `onload`（在目标页同步脚本执行完、定时器回调之前触发）把 hash 改成 `javascript:` 伪协议，第二次读取即执行任意 JS。

## 原理

- `location.hash` 完全由客户端控制，且不会随请求发送给服务端；页面分两次读取同一个 hash，第一次用于校验、第二次用于导航，就构成典型的 TOCTOU（检查与使用分离）。
- 典型代码形态：

  ```js
  const whitelist = ['trusted.example'];
  var url = new URL(location.hash.substr(1));      // 第一次读取：校验
  if (whitelist.indexOf(url.hostname) > -1) {
      document.write('Redirecting you to ' + encodeURIComponent(url.href) + '...');
      window.setTimeout(function () {
          location = location.hash.substr(1);      // 第二次读取：导航 sink
      });
  } else {
      document.write(url.hostname + ' is not a valid domain.');
  }
  ```

- 第一次读取时把 hash 设为 `#http://trusted.example`（URL 的 hostname 在白名单中）即可进入 if 分支；`document.write` 里的 `encodeURIComponent(url.href)` 已编码，不是利用点；真正的 sink 是定时器回调里的 `location = location.hash.substr(1)`——`location` 赋值接受 `javascript:` URI 并在当前文档源中执行。
- **时间窗为什么稳定存在**：`setTimeout` 省略延迟参数时按规范取 0，浏览器实际有最小延迟（嵌套定时器不小于 4ms）；而 `onload` 在文档同步脚本执行完、资源加载完成时立即触发，不等待尚未到期的定时器。目标页只有内联脚本时，剩余同步代码在远小于 4ms 内执行完，`onload` 必然先于定时器回调。
- 攻击者页面把目标页嵌入 iframe：首次加载用白名单 hash；`iframe.onload` 触发时把 `iframe.src` 改为「同一 URL + 新 fragment」的 `#javascript:alert(document.domain)`。仅 fragment 变化属于同文档导航，**不会重新加载文档**，目标页挂起的定时器继续存在；回调随后读取到新 hash 并执行伪协议。
- 文章用实验验证了 onload 与定时器的顺序：被嵌入页打印 step1/2/3 后 `setTimeout(step4, 5000)`，父页在 `iframe.onload` 里打印 "load iframe finished"，输出顺序为 step1→step2→step3→load iframe finished→step4；对无延迟的 `setTimeout` 实测约 59ms，远大于剩余同步代码执行时间。
- 长 hash 拖延法不成立：超长锚点值既不改变定时器延迟，也不改变 onload 的触发条件（同步脚本执行完即触发），无法把窗口「拉长」到有利位置。

## 触发条件

- 页面多次读取 `location.hash`，校验用的值与最终使用（导航）的值不是同一次读取；
- 第二次读取的值进入 `location`、`location.href`、`location.assign` 等导航 sink，且未做 scheme 白名单（只允许 http/https/相对路径）；
- 目标页可被 iframe 嵌入（无 `X-Frame-Options`/CSP `frame-ancestors` 限制）；
- 定时器延迟（默认最小 4ms 或显式值）大于定时器启动后剩余同步代码的执行时间，onload 能先触发；
- 改 hash 采用 fragment-only 导航，不触发目标页重新加载。

## 利用步骤

1. 阅读目标页源码，确认 `location.hash` 被读取两次：一次进入校验/分支，一次在 `setTimeout`/`setInterval` 回调中进入导航 sink；
2. 构造首个 hash：`#http://trusted.example`（白名单域名），确认页面走「通过校验」分支；
3. 构造攻击页：iframe 首次 src 带白名单 hash，`onload` 中把 src 改为同一 URL 的 `#javascript:alert(document.domain)`；
4. 受害者打开攻击页后，目标页定时器回调读取新 hash，`javascript:` 载荷在目标源执行；
5. 若目标限制嵌入，改用 `window.open` 打开目标页并在适当时机修改其 hash（跨域时只能改 `src`/地址，同源时可直接改 `contentWindow.location.hash`）。

## PoC

```html
<iframe id="f" src="https://target/index.html#http://trusted.example"></iframe>
<script>
  const f = document.getElementById('f');
  f.onload = () => {
    // 仅 fragment 变化：同文档导航，目标页挂起的 setTimeout 不会重置
    f.src = 'https://target/index.html#javascript:alert(document.domain)';
  };
</script>
```

同源时也可直接：`f.contentWindow.location.hash = 'javascript:alert(document.domain)'`。文章同时给出时间估算解法（在第一次读取完成后、定时器触发前用 `setTimeout` 改 src），但依赖精确计时、不稳定；onload 解法不依赖计时。

## 变体与关联

- **无定时器的 TOCTOU**：两次读取之间只要有异步间隙（`fetch`/`await`、`postMessage`、事件回调）即可复用同一思路；
- **javascript: 导航 sink 基础**：查询参数/哈希直接流入 `location.href` 等未校验 scheme 的 sink（见 [[web-generic-xss-dom-js-scheme-navigation-sink]]）；
- **时序类同源化**：opener 先跳目标源再回写 javascript: URL 的时序绕过（见 [[web-generic-xss-opener-location-javascript-uri-timing-bypass]]）；
- **DOM hash XSS 调试**：无回显时用断点/语法错误定位 hash 拼接 sink（见 [[web-generic-xss-dom-hash-settimeout-debug-construction]]）；
- **无效变体**：用超长 hash 拖延执行时间不影响 onload 与定时器的相对顺序，不能作为可靠利用手段。

## 检测与防御

- **修复**：hash 只读取一次存入变量，校验与使用同一个值；对导航目标做 scheme 白名单（仅允许 `http:`/`https:`/相对路径），拒绝 `javascript:` 等伪协议。
- **加固**：`X-Frame-Options: DENY/SAMEORIGIN` 或 CSP `frame-ancestors` 限制被嵌入；CSP 禁止内联脚本与 `javascript:` 导航可降低危害。
- **检测**：源码中出现多处 `location.hash` 读取、`setTimeout`/`setInterval` 回调中的 `location` 赋值；前端监控 hash 中出现 `javascript:`/`data:` 等伪协议（hash 不经过服务端，需客户端埋点）。
- **边界**：仅过滤 `<`/`>` 或对 hash 做 HTML 编码不影响本手法；关键在于导航 sink 的 scheme 校验缺失与两次读取分离。
