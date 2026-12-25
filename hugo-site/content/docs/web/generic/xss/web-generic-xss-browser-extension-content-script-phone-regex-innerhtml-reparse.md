---
id: web-generic-xss-browser-extension-content-script-phone-regex-innerhtml-reparse
title: 浏览器扩展 content script 电话正则重渲染 DOM XSS：把文本节点 data 赋给 innerHTML 激活惰性 HTML，在 accounts.google.com/facebook.com 执行
type: scenario
domain: web
path: web/generic/xss
technique: extension-content-script-text-innerhtml-reparse
tags:
- web
- xss
- dom-xss
- browser-extension
- content-script
- innerhtml
- reparse
- google-voice
- phone-regex
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-22'
updated: '2026-11-22'
verification:
  verified_by: verifier-V1005
  verified_at: '2026-11-22T03:42:57+08:00'
  notes: 已对照原文与3/3图核对：contentscript.js Wg() 的 w=a.data;y=w.replace(f,h);u.innerHTML=y 重渲染路径与原文代码逐行一致；图02 accounts.google.com 弹窗载荷 +11113334455 "><img src=x onerror=alert(document.domain)>、图03 facebook 搜索载荷 +11113334444 <img src=x onerror=alert(1)> 与卡片PoC完全吻合；原文误称DOM-XPath注入，卡片按真实根因(文本节点data写入innerHTML重解析)描述并明确标注修正，属正确处理；dedup top候选DOMPurify重解析链verdict=new无重复；扩展版本未声明故不设affected_versions；无 sources/作者/URL 泄漏
url: /docs/web/generic/xss/web-generic-xss-browser-extension-content-script-phone-regex-innerhtml-reparse/
draft: false
kb_aliases:
- Google Voice 扩展 XSS
- 扩展 content script XSS
- 文本节点 innerHTML 重解析
- 电话号码正则 XSS
- DOM XSS accounts.google.com
- facebook.com 扩展 XSS
---

## 一句话结论

Google Voice 浏览器扩展的 content script 会遍历页面文本节点、用正则找美国电话号码并把命中文本改成可点击 span；它把文本节点的原始 `data` 字符串做 `replace` 后赋给新 span 的 `innerHTML`，于是同一文本节点里原本惰性显示的 `<img src=x onerror=...>` 被重新解析为真实元素，在扩展可注入的 accounts.google.com / facebook.com 等高价值源上执行 JS，构成 DOM XSS（Bug Bounty 奖励 $3,133.7）。

## 原理

- **扩展行为**：content script `contentscript.js` 的 `Wg()` 用 `document.evaluate('.//text()[normalize-space(.) != ""]', ...)` 遍历页面内非空文本节点，用正则匹配美国电话号码格式（`\+1\d{10}` 或 `\(?\d{3}\)?[ -./]{1,3}\d{3}[ -.]{1,2}\d{4}` 等），命中后把号码包进 `<span id="gc-number-N" class="gc-cs-link" title="Call with Google Voice">号码</span>`，实现"点击号码用 Google Voice 拨打"。
- **危险的重渲染路径**：当文本节点的父元素已有子元素时，代码走 `w = a.data; y = w.replace(f, h); u = Qc("SPAN"); u.innerHTML = y;` 再把 u 插到该文本节点之后。`a.data` 是该文本节点的**原始文本**，页面若用 `textContent`/等价方式渲染用户可控字符串（Gmail 邮件摘要、Facebook 搜索结果与群组名等），其中的 `<img ...>` 只是普通字符、处于惰性状态；一旦把它整体赋给 `innerHTML`，浏览器按 HTML 重新解析，`<img src=x onerror=alert(1)>` 变成真实元素触发 onerror。
- **电话号码是触发器**：要走通 `replace + innerHTML` 分支，文本里必须先有一个符合电话号码格式的串；攻击者把号码和 HTML 载荷放在同一条文本节点即可，例如 `444-555-4455 <img src=x onerror=alert(1)>`。号码本身不参与注入，只是绕过扩展的匹配 gate。
- **执行源与危害**：Google Voice 扩展的 content script 在 accounts.google.com、facebook.com 等站点运行，注入的脚本以这些源的身份执行（原文截图在 accounts.google.com 上弹出 `document.domain`，在 Facebook 搜索页弹出 alert）。这意味着可读取该源页面数据、以受害者已登录身份发请求，扩展场景下还可能调用扩展的特权 API。
- **原文术语修正**：作者把 `document.evaluate` 称为"DOM-XPath 注入"，实际 XPath 表达式是常量、不接受文本内容拼接，不存在 XPath 注入；真正根因是"文本节点数据 → innerHTML 重解析"。
- **修复思路**：修复只把电话号码变量（如 `+12223334455`）放进接收器，而不是把整段文本节点数据写回 `innerHTML`；等价于用 `textContent` 设置号码、用 `createElement` 构造 span，避免对原始文本做 HTML 重解析。

## 触发条件

1. 受害者安装了含该 content script 的扩展（Google Voice 扩展，作用域包含 accounts.google.com、facebook.com 等）。
2. 攻击者能向这些页面注入/投递文本内容（Gmail 邮件正文或摘要、Facebook 搜索结果、群组名、帖子文本等），且文本渲染为纯文本（textContent 类，非 HTML）。
3. 同一条文本节点内同时存在：符合扩展正则的电话号码串 + 可执行的 HTML 片段（`<img onerror>`、`<svg onload>` 等）。
4. 扩展对该文本节点采用 `innerHTML` 重渲染而非文本节点拼接。

## 利用步骤

1. 确认目标浏览器安装 Google Voice 扩展（或任何"识别电话号码/链接/语法并改写文本"的扩展），确认其 content script 注入的域（accounts.google.com、facebook.com、mail.google.com 等）。
2. 在可控文本中放入电话号码 + HTML 载荷，如 Gmail 邮件主题/正文、Facebook 搜索关键词或群组名：`444-555-4455 <img src=x onerror=alert(1)>`。
3. 受害者打开/滚动到该内容，扩展扫描文本节点命中电话号码后执行 `innerHTML` 重渲染。
4. 载荷被解析为真实元素执行；在 accounts.google.com 上可进一步读取页面数据或发起带登录态的请求。

## PoC

```text
# 文本载荷（放入 Gmail 邮件内容或 Facebook 搜索/群组名）
444-555-4455 <img src=x onerror=alert(1)>

# accounts.google.com 上验证执行源（原文截图）
+11113334455 "><img src=x onerror=alert(document.domain)>

# Facebook 搜索页同样命中
+11113334444 <img src=x onerror=alert(1)>
```

触发链：扩展遍历文本节点 → 正则命中电话号码 → `w = a.data; y = w.replace(f, h); u.innerHTML = y` → `<img onerror>` 被解析执行。

## 变体与关联

- 同类易感扩展：链接识别（linkify）、优惠券/价格识别、语法检查、翻译、密码管理器等凡是"扫描页面文本 → 字符串替换 → innerHTML 回写"的 content script 都有相同模式；电话号码只是其中一种 gate。
- 注入面不限于邮件正文：页面标题、搜索结果、群组/页面名、通知摘要等一切以 textContent 渲染且被扩展扫描的文本。
- 与"净化后文本重解析"类 mXSS 的区别：本场景没有净化器，问题在于扩展把**未转义的文本节点数据**当 HTML 重新解析；参见 [[web-generic-xss-dompurify-textcontent-innerhtml-reparse]]（textContent/innerHTML 重解析的净化器变体）。
- 与浏览器内置页 XSS 的共性：低权限可控字符串进入高权限渲染上下文即形成特权 XSS，参见 [[web-generic-xss-browser-ntp-topsites-title-privileged-page-xss]]。

## 检测与防御

- 扩展开发：禁止把文本节点 `data`/`textContent` 直接赋给 `innerHTML`；用 `textContent` 填号码、`createElement` 建 span，或先做 HTML 转义/白名单净化；只对匹配到的号码值做包装，不回写整段文本。
- 缩小 content script 作用域（`matches` 最小化）与权限；高风险源（accounts.google.com 等）避免使用文本重写类扩展。
- 商店审核/静态扫描：检索 content script 中 `innerHTML`、`insertAdjacentHTML`、`.data` 与文本扫描组合。
- 用户侧：只安装可信扩展，定期审计扩展权限；企业可用扩展白名单策略。
- 检测：扩展在 accounts.google.com/facebook.com 等页面产生含 onerror/onload 的 DOM 节点；邮件/社交内容中出现"电话号码 + HTML 标签"组合。
