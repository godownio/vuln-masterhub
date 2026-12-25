---
id: web-generic-open-redirect-trusted-chain-terminal-js-injection-phishing
title: 可信域多级跳转链末端 JS 参数注入：借大厂域名接力在可信站执行任意脚本投放钓鱼
type: scenario
domain: web
path: web/generic/open-redirect
technique: trusted-redirect-chain-terminal-js-injection-phishing
tags:
- open-redirect
- redirect-chain
- js-injection
- eval
- phishing
- whitelist
- trusted-domain
- web
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1269
  verified_at: '2026-12-14T19:58:22+08:00'
  notes: 已对照原文核对：url_check→分享中转→末端 ct 接口 bs 参数未转义拼入内联 JS，闭合串 %22}}%0a;eval(atob(...));%0aif(O){if(B){%22 与图03 高亮处一致；Referer/UA 差异投放与 c.pc.qq.com 停止访问页与图04/05 一致。原文未公布末端完整 URL 与代码，PoC 为结构示意未执行；多层跳转链为抓包确认、未复现。
url: /docs/web/generic/open-redirect/web-generic-open-redirect-trusted-chain-terminal-js-injection-phishing/
draft: false
kb_aliases:
- 跳转链末端 JS 注入
- 白名单跳转链钓鱼
- bs 参数闭合 eval 注入
- url_check 跳转接力
---

## 一句话结论

把多个大厂可信站点的 URL 跳转/分享接口串成 A→B→C 接力链，再利用末端站点某参数未经转义直接拼接进内联 JS 的缺陷（闭合字符串后 `eval` 自定义代码），即可在可信域名下执行任意 JS 并加载攻击者钓鱼脚本；受害者看到的链接全程由知名域名组成，可降低警觉并绕过部分链接检测。

## 原理

- **可信域接力**：跳转接口 A（如 `url_check?url=B`）只校验目标属于可信域；B 是另一家大厂的分享/中转接口，同样接受 url 参数并跳转到 C。攻击者逐层嵌套，使整条链每一跳都落在可信域名，最终到达攻击者选定的末端 C。
- **末端注入点**：C 的页面把某个参数（本例 `bs`）未经转义直接拼进内联 JS 源码。攻击者在参数里用 `"}}%0a;` 闭合 JS 字符串与对象结构、结束语句，写入 `eval(atob("..."))` 由 eval 执行 base64 解码后的任意 JS（如 `document.write` 加载远程脚本），再补 `if(O){if(B){` 等残片保持剩余代码语法完整。
- **为什么成立**：浏览器对内联脚本按 JS 语法解析，HTML 实体/引号转义规则不适用（见 JS 上下文注入卡）；跳转链负责把受害者带到 C，而脚本执行发生在 C 的源下——可信域 + 任意脚本 = 可在可信页面内投放任意钓鱼内容/跳转。
- **多层 URL 编码**：传播链接中参数被逐层 URL 编码（`%25` 等），分析时需逐层解码才能还原真实链路；这也是绕过人工检查与部分检测的方式。
- **反分析与甩锅**：末端页面检测 Referer/UA（是否手机端/来自目标应用），条件不满足时跳转到某大厂的「停止访问」提示页，制造「是平台拦截」的错觉、误导分析者。

## 触发条件

- 存在一个以上接受 url/回跳参数的大厂可信域接口，且允许跳到下一跳可信域；
- 末端站点把某请求参数直接拼接进内联 JS（字符串/对象字面量上下文）且未做 JS 转义；
- 受害者使用会跟随整条跳转链的客户端（浏览器/内置 WebView）；
- 末端页面可能需要特定 Referer/UA 才展示注入后的页面。

## 利用步骤

1. 从传播链接开始逐层 URL 解码，记录每一跳的域名与参数名（如 `url_check?url=` → 分享中转 → `ct?...&bs=`）。
2. 确认每跳的校验范围：只允许可信域时，选择下一跳仍是可信域的接口。
3. 在末端站点参数上做语法探测：用引号/大括号闭合观察页面 JS 报错或渲染变化，确定拼接上下文。
4. 构造 payload：闭合字符串与对象（`"}};` 等），以 `eval(atob("..."))` 或 `document.write("<script src=...>")` 加载攻击者脚本，尾部补残片配平语法。
5. 对 payload 做多层 URL 编码后放入最内层参数，保持外层可信域不变。
6. 按目标来源设置 Referer/UA 条件投递，验证最终在可信域页面加载钓鱼内容。

## PoC

结构示意（占位域名，不针对任何在线站点）：

```text
A: https://trusted-a.example/url_check?url=<URL编码后的B>
B: https://trusted-b.example/share?...&u=<URL编码后的C>
C: https://trusted-c.example/ct?...&bs=<注入串>

bs 注入串（解码后的语法形态）:
  ...&bs=333%22}}%0a;eval(atob("<base64: document.write 加载远程脚本>"));%0aif(O){if(B){%22...
```

说明：原文只公开链路形态与 `bs` 可控点，未公布末端站点完整代码；`eval(atob(...))` 执行自定义 JS 是原文抓包确认的行为，PoC 为按原文逻辑重写的结构示意，未执行。

## 变体与关联

- 变体：末端不一定要 eval——任何内联脚本拼接点（见 JS 上下文注入卡）都能承载；也可只利用跳转链本身直达钓鱼站（见嵌套可信链卡）。
- 关联：[[web-generic-open-redirect-nested-trusted-chain-bypass]]（嵌套参数/可信站 302 接力）、[[web-generic-xss-javascript-context-injection]]（闭合字符串注入 JS）、[[web-generic-oauth-login-callbackurl-script-context-xss]]（单跳回跳参数写入 script 块）、[[web-generic-open-redirect-upload-html-whitelisted-domain-chain]]（白名单域中转）、[[web-generic-xss-reflected-form-phishing-textarea-absorb]]（同源钓鱼表单）。
- 边界：每跳校验可能随版本变化；末端 Referer/UA 检测不满足时看不到 payload；若末端有 CSP 禁止内联脚本，eval 注入会被拦截。

## 检测与防御

- 检测：监控跨大厂域名的多级 url 参数链（尤其外层为 url_check/分享/中转接口）；分析传播链接时逐层解码，检查最内层参数中的闭合字符、`atob`/`eval` 特征。
- 防御：跳转接口只允许一跳且精确域名白名单，分享/中转接口同样校验；所有参数输出按上下文编码（JS 字符串转义/JSON 序列化）；CSP 禁止内联脚本；不要把 Referer/UA 差异化响应当作安全边界。
