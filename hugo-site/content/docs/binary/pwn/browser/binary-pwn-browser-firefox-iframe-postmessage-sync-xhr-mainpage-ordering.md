---
id: binary-pwn-browser-firefox-iframe-postmessage-sync-xhr-mainpage-ordering
title: Firefox 利用的跨文档执行同步：子 iframe 文档中止后主页面续跑，同步 XHR 阻塞期间派发 postMessage 让主页面在子文档脚本中间先执行（point1→point2→point3）
type: scenario
domain: binary
path: binary/pwn/browser
technique: firefox-iframe-postmessage-sync-xhr-mainpage-ordering
tags:
- pwn
- browser
- firefox
- iframe
- postmessage
- synchronous-xhr
- event-loop
- timing
- exploit-primitive
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1332
  verified_at: '2026-12-16T20:50:20+08:00'
  notes: 已对照原文全文核对：about:blank 中止后报 NotSupportedError、子 iframe 保主页面存活、sync.html/sync2.html 代码与 point 1(child)→point 2(main page)→point 3(child) 输出顺序、同步 XHR 阻塞期处理 message 队列、延迟响应端点均与原文一致；未实测。
url: /docs/binary/pwn/browser/binary-pwn-browser-firefox-iframe-postmessage-sync-xhr-mainpage-ordering/
draft: false
kb_aliases:
- 同步 XHR 转动事件循环调度
- postMessage 同步桥
- iframe 文档中止后主页面继续执行
- sync XHR event loop spin
- 跨文档 JS 执行顺序控制
- 子 iframe 触发主页面执行
---

## 一句话结论

浏览器利用的两个时序问题可组合解决：把触发页放进子 iframe，子文档因 `location.replace("about:blank")` 中止后主页面 JS 上下文仍然存活；再在子文档先 `parent.postMessage()` 排队、紧接着发一个会被服务器延迟的同步 XHR，XHR 阻塞转动事件循环时主页面处理 `message` 事件并执行自己的代码，XHR 返回后子文档继续——从而把“必须在子文档构造函数这一时刻创建/操作、却又必须在主页面上下文使用”的代码精确插进子文档脚本中间（输出顺序 point 1 → point 2 → point 3）。

## 原理

- **问题一：文档中止后不能在同一文档继续跑 JS**。触发类漏洞（如 CVE-2018-18500）需要导航中止当前文档；中止后再在该文档执行脚本会报 `NotSupportedError: Refusing to execute function from window whose document is no longer active`。把触发页放进子 `iframe`（`f.srcdoc = ...` 或独立 HTML），子文档中止不影响主页面的 JS 上下文。
- **问题二：在子文档里创建的对象在文档中止后不可用**。原文指出子 iframe 文档中止后，从中创建的 `XMLHttpRequest`/`FileReader` 等对象会脱离父级、无法按预期使用；而利用又要求在自定义元素构造函数执行的特定时刻创建这些对象。
- **机制**：同步 XHR 在等待响应期间会让事件循环处理已排队的任务。子文档先 `parent.postMessage("", "*")` 把消息事件排进队列，再执行到延迟响应端点的同步 XHR：`send()` 阻塞期间主页面收到 `message` 并在自己的上下文中运行处理函数，XHR 返回后子文档恢复执行。
- **顺序**：子文档打印 point 1 → 进入 `delay_xhr.send(null)`，主页面 `message` 处理函数打印 point 2 → XHR 返回后子文档打印 point 3。主页面在 point 2 时刻既能操作主页面自己创建的 XHR/FileReader，又能与子文档被暂停的构造函数窗口对齐。
- 同一同步 XHR 阻塞也被用来让 `nsHtml5StreamParser` 的延迟销毁/GC 在自定义元素构造函数返回前完成（见关联卡），两者常一起使用。

## 触发条件

- 页面可执行 JS，能创建 iframe、收发 postMessage。
- 有一个响应可被延迟的 HTTP 端点（原文用 `/delay.xml`），让同步 XHR 阻塞足够久以完成主页面任务。
- 利用需要在文档中止后继续执行、或在子文档执行到某一时刻时借用主页面上下文（如 CVE-2018-18500 链中创建/使用 XHR、FileReader）。

## 利用步骤

1. 主页面（sync.html）注册 `message` 监听，并创建指向子页面（sync2.html）的 iframe。
2. 子页面里先 `delay_xhr.open('GET', '/delay.xml', false)`，调用 `parent.postMessage("", "*")`，打印 point 1 后 `delay_xhr.send(null)`。
3. 阻塞期间事件循环处理 message 事件 → 主页面执行 point 2：在主页面上下文创建/使用 XHR、FileReader 等对象，或继续执行后续利用逻辑。
4. 服务器返回，子页面 `send` 返回，执行 point 3（可继续触发流程）。
5. 原文 PoC 输出顺序：point 1 (child) → point 2 (main page) → point 3 (child)。

## PoC

```html
<!-- 主页面 sync.html -->
<body>
<script>
function receiveMessage(event) { console.log("point 2"); /* 在此主页面上下文创建/使用对象 */ }
addEventListener("message", receiveMessage, false);
let f = document.createElement("iframe");
f.src = "sync2.html";
document.body.append(f);
</script>
</body>
```

```html
<!-- 子页面 sync2.html -->
<body>
<script>
var delay_xhr = new XMLHttpRequest();
delay_xhr.open('GET', '/delay.xml', false);   // 服务器延迟数秒再响应
parent.postMessage("", "*");
console.log("point 1");
delay_xhr.send(null);                          // 阻塞期间主页面处理 message
console.log("point 3");
</script>
</body>
```

输出：point 1 (child) → point 2 (main page) → point 3 (child)。

## 变体与关联

- 触发页放在子 iframe 保持主页面存活：原文用 `f.srcdoc = ...` 的子 iframe 示例（主页面 `console.log("this runs in the main page")` 与子文档 `this runs in the child iframe`）。
- 同步 XHR 转动事件循环在漏洞内部的作用（让异步销毁/GC 于构造函数返回前完成）见 `binary-pwn-browser-firefox-cve-2018-18500-custom-element-mhandles-write-after-free`。
- 在 point 2 创建/使用对象服务于 FileReader 任意读写原语，见 `binary-pwn-browser-firefox-filereader-mfiledata-mdatelen-arraybuffer-arb-rw`。

## 检测与防御

- 同步 XHR 已被现代浏览器视为弃用；主页面出现同步 XHR（尤其指向延迟端点）+ iframe + postMessage 的组合具有利用准备特征，可用于分析/流量侧识别。
- 浏览器侧逐步限制/禁用主线程同步 XHR 会削弱此同步手法的确定性。
- 扫描器/沙箱侧可在同步 XHR 回调事件窗口检查重入创建对象与文档状态异常。
