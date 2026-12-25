---
id: web-generic-xss-some-jsonp-callback-document-write-staging
title: SOME 攻击：encodeURI 未编码 & 覆盖 JSONP callback，经 top.x.document.write 往同源 iframe 分片写入脚本执行任意 JS
type: scenario
domain: web
path: web/generic/xss
technique: some-jsonp-callback-override-document-write-staging
tags:
- web
- xss
- jsonp
- callback
- some
- same-origin
- iframe
- document-write
- encodeuri
- length-limit
- javascript
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V997
  verified_at: '2026-11-21T20:01:24+08:00'
  notes: 已对照原文核对：encodeURI 不编码 &、PHP 重复参数取最后、callback 过滤 [^a-z0-9.]、code≤10 字符、JSON_HEX_TAG 失效与 document.write 分片（含 iframe name 承载 alert(document.domain)）均与原文一致；两张截图与正文弹窗一致。未实际运行 PoC。
url: /docs/web/generic/xss/web-generic-xss-some-jsonp-callback-document-write-staging/
draft: false
kb_aliases:
- SOME 攻击
- Same Origin Method Execution
- 同源方法执行
- JSONP callback 参数覆盖
- encodeURI 不编码 &
- top.x.document.write
- callback 方法路径调用
- document.write 分片写入
---

## 一句话结论

页面把 `code` 参数经 `encodeURI` 拼进 `check_code.php?callback=callback&code=...`，而 `encodeURI` 不编码 `&`/`=`，在 code 里写 `1&callback=alert` 即可让后端用最后一个同名参数把 callback 覆盖成任意「点号属性链方法」；再配合攻击者同源页面里的命名 iframe，把 callback 设为 `top.x.document.write`，用多次 ≤10 字符的 code 分片调用 document.write 往同源 iframe 写入 `<script>...eval(top[2].name)...</script>`，最终在目标源内执行 `alert(document.domain)`——即 SOME（Same Origin Method Execution）攻击。

## 原理

- **客户端参数拼接**：页面脚本用 `s.src = '/xss_2020-06/check_code.php?callback=callback&code=' + encodeURI(code)` 动态插入脚本。`encodeURI` 的保留字符集包含 `& / ? : @ = + $ , ; #`，所以 code 中的 `&`、`=` 原样进入 URL：提交 `1&callback=alert` 后实际请求为 `?callback=callback&code=1&callback=alert`。
- **重复参数覆盖**：PHP 的 `$_GET` 对同名参数取**最后一个**，于是 `$callback = 'alert'`，页面固定的 `callback=callback` 被覆盖。后端 `preg_replace("/[^a-z0-9.]+/i","",$callback)` 只保留字母、数字和点，正好允许 `alert` 以及 `top.x.document.write` 这类点号方法路径；`print "$callback($json)"` 于是变成 `alert("Invalid code: '...'")`，浏览器加载该脚本即弹窗（直接 XSS）。
- **长度限制只约束注入点**：`mb_strlen($key) <= 10` 只限制 code 的值，不限制被 `&` 切出来的 callback 参数，也不限制运行时能触达的其它数据；JSON 响应里固定夹带 `Invalid code: '...'` 文本，是拼装 payload 时需要注释掉的干扰。
- **SOME 部分**：仅覆盖 callback 只能执行「函数名(JSON字符串)」形式，无法带出 `document.domain` 等更长的表达式。SOME 利用两个条件：① 攻击者能在目标同源下放一个可编排 iframe 的页面；② 目标存在把可控参数当回调执行（callback 可含点号）的 JSONP 端点。攻击页放三个同源 iframe：`x`（写入目标）、`m`（反复加载注入 URL 的 JSONP 脚本）、第三个 `name="alert(document.domain)"`。JSONP 脚本在 `m` 中执行时，`top` 是攻击页顶层窗口，`top.x` 是同源命名 iframe，因此 `top.x.document.write(...)` 可以跨窗口写目标页 DOM——若攻击页与目标不同源，该访问被同源策略拦截，链不成立。
- **JSON_HEX_TAG 为何无效**：`json_encode($result, JSON_HEX_TAG)` 会把 JSON 字符串里的尖括号转成「反斜杠 + u003C/u003E」的 Unicode 转义序列，这只是 **JS 字符串字面量**层面的转义。当 callback 是 `document.write` 时，JS 引擎先在字符串字面量解析阶段把 `<` 还原成真实尖括号，再传给 `document.write`，写入文档的是解码后的 HTML，转义完全失效。
- **分片拼装**：每次 code ≤10 字符，用 document.write 逐片写入，且利用 HTML 原始文本解析规则：第一片 `<script>/*` 打开 script 元素并进入块注释，后续每片自带的 `Invalid code: '` 文本都被包在 `/*...*/` 注释里；`*/eval(/*`、`*/top[2]/*`、`*/.name)//` 依次关闭/重开注释并拼出 `eval(top[2].name)`，最后一片 `</script>` 被 HTML 解析器识别为 script 结束标签（HTML 解析器不理会 JS 注释）。因为首片留下了未闭合的 `<script>`，写目标的文档一直处于解析中状态，后续 `document.write` 是追加而不是隐式 `document.open()` 清空。
- **最终执行**：拼出的脚本为 `<script>/*...*/eval(/*...*/top[2]/*...*/.name)//...</script>`，第三个 iframe 的 `name` 属性是 `alert(document.domain)`，`eval` 在写目标的同源文档里执行它，完成目标源内的任意 JS 执行。

## 触发条件

- 页面把用户输入经 `encodeURI`（或任何不编码 `&`/`=` 的编码）拼进带 `callback=` 的 JSONP/脚本端点 URL，且注入参数位于 `callback` 之后，可以用 `&callback=` 追加同名参数覆盖。
- 后端对重复参数取最后一个（PHP 默认）或存在等价 HPP 行为；callback 过滤允许点号/属性链（如 `[^a-z0-9.]+`），方法路径可写。
- 注入值仅受长度限制、无字符过滤（本例 ≤10 字符），且响应中夹带的固定文本可被 JS 注释/HTML 解析吞掉。
- 攻击者能在目标同源下放置可控 HTML（同源 HTML 上传、页面托管、存储型 HTML 等）以编排 iframe；跨源时 `top.x` 访问被同源策略阻止。
- 页面/端点无 CSP 阻断该同源脚本加载与 document.write 产生的内容（本例端点自行设置 `X-XSS-Protection: 0` 与 `nosniff`，不影响该链）。

## 利用步骤

1. 审计前端：确认 `encodeURI(code)` 拼 URL、参数顺序（`callback` 在 `code` 前）、回调名过滤规则和 code 长度限制。
2. 直接验证参数覆盖：表单提交 `1&callback=alert`，或访问 `?code=1%26callback=alert`（`%26` 即 `&`）。请求最终变成 `?callback=callback&code=1&callback=alert`，响应 `alert("Invalid code: '1'")` 触发弹窗。
3. 确认 callback 可写点号方法路径（本例 `top.x.document.write` 全部小写字母+点，能过 `[^a-z0-9.]` 过滤）。
4. 在目标同源托管攻击页：iframe `x` 加载目标页作为写入目标，iframe `m`（id=m）用于反复加载注入 URL，第三个 iframe 的 `name` 放最终 payload `alert(document.domain)`。
5. 攻击页按顺序异步加载 `m`，每次设置 `m.src = '<目标页>?code=<分片>%26callback=top.x.document.write'` 并等待 onload：分片依次为 `<script>/*`、`*/eval(/*`、`*/top[2]/*`、`*/.name)//`、`</script>`，每个都 ≤10 字符。
6. 脚本在写目标 iframe 的文档中拼装完成后立即执行 `eval(top[2].name)`，在目标源内执行 `alert(document.domain)`。

## PoC

```text
# 直接验证 callback 覆盖（code=1&callback=alert）
GET /xss_2020-06/check_code.php?callback=callback&code=1&callback=alert
-> alert("Invalid code: '1'")
# 页面侧等价入口（表单或 URL）
?code=1%26callback=alert
```

```html
<!-- SOME 攻击页（需与目标同源托管） -->
<iframe src="https://target/xss_2020-06/" name="x" onload="go()"></iframe>
<iframe src="https://target/xss_2020-06/" name="y" id="m"></iframe>
<iframe src="https://target/xss_2020-06/" name="alert(document.domain)"></iframe>

<script>
function loadIframe(payload){
  return new Promise(resolve => {
    m.src = `https://target/xss_2020-06/?code=${payload}%26callback=top.x.document.write`;
    m.onload = function(){ return resolve(this); }
  });
}
async function go(){
  await loadIframe("<script>/*");
  await loadIframe("*/eval(/*");
  await loadIframe("*/top[2]/*");
  await loadIframe("*/.name)//");
  await loadIframe("<\/script>");
}
</script>
```

写目标 iframe 最终得到的脚本等价于：

```html
<script>/*'Invalid code: '*/eval(/*'Invalid code: '*/top[2]/*'Invalid code: '*/.name)//'Invalid code: '</script>
```

## 变体与关联

- **callback 目标换成其它方法**：`location.assign`/`location.replace` 可做同源导航型 XSS 或开放重定向；`document.write` 适合分片写 DOM；若全局存在可被调用的函数（如 `alert`、业务全局回调），可直接以函数名形式调用。SOME 的本质是「让 JSONP 端点替攻击者调用任意同源可访问方法」。
- **编码差异变体**：若前端改用 `encodeURIComponent`，`&` 会被编码成 `%26`，需寻找其它参数分割点（如 PHP 的 `;` 分隔符、重复参数、二次解码）或 HPP 路径。
- **对比 [[web-generic-xss-csp-self-callback-perload-char-limit-staging]]**：两者都利用「单段长度限制 + 多段拼装」，但该卡是多个 `<script src>` 共享全局作用域分片赋值，本卡是跨窗口 `document.write` 把多段写进同一 DOM 并借未闭合 script 保持文档解析态，且 callback 是方法路径（SOME），机制不同。
- **对比 [[web-generic-xss-document-write-script-src-param-jsonp]]**：同是 document.write + JSONP 组合，该卡是 URL 参数直接控制 script src 路径与查询串；本卡是 callback 覆盖后由 JSONP 端点调用 `top.x.document.write`，利用的是跨窗口方法调用的同源信任。
- **对比 [[web-generic-xss-hpp-duplicate-callback-param-script-reflection]]**：同为重复同名参数，该卡依靠服务端逗号拼接 + 第二个参数闭合字符串；本卡是客户端 encodeURI 不编码 `&` 造成参数切分，覆盖固定 callback 后进一步做 SOME。
- **对比 [[web-generic-xss-iframe-name-eval-name-length-limit]]**：都借 iframe name 携带完整 payload 再 eval，但该卡注入点直接是 script 上下文且只写 `eval(name)`；本卡还需先绕过回调固定、长度与 JSON 包装，用 document.write 分片构造脚本。

## 检测与防御

- **端点修复**：callback 严格限定为合法 JS 标识符（`^[A-Za-z_$][A-Za-z0-9_$]{0,63}$`），禁止点号与属性链；对重复参数显式 400 拒绝；只允许预定义回调名映射，不原样 `print "$callback(...)"`。
- **客户端修复**：不要把用户输入手工拼进 JSONP URL；用 `URL`/`URLSearchParams` 构造并确保 `&`、`=` 被编码（`encodeURIComponent`），但不应把「编码函数」当唯一防线，参数顺序也不应成为安全边界。
- **消除 SOME 前提**：同源 HTML 上传/托管应隔离到独立 origin（沙箱域），或强制 `Content-Type: text/plain`/`Content-Disposition: attachment`，避免攻击者获得可编排的同源窗口。
- **不要依赖长度限制与 JSON_HEX_TAG**：长度限制只约束单段写法；`JSON_HEX_TAG` 只影响 JS 字符串字面量的解析层，document.write 等 sink 写入的是解码后的字符串，需从 sink 侧做 HTML 编码/信任边界。
- **检测**：请求中出现 `code=...%26callback=` 或 `code=...&callback=` 形态、callback 值包含点号属性链（`top.`、`document.write`、`location.assign`）；同一同源 iframe 反复加载同一 JSONP URL 的异常序列；响应中 `callback` 参数为非预期函数名。
