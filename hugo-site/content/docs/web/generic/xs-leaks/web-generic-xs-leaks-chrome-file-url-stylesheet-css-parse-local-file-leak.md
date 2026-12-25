---
id: web-generic-xs-leaks-chrome-file-url-stylesheet-css-parse-local-file-leak
title: file:// 资源无 Content-Type 被 Chrome 当 CSS 解析：本地恶意 HTML 用 link stylesheet 加载本地文件 + CSS 注入自定义属性经 getComputedStyle 泄露（Chromium 788936）
type: scenario
domain: web
path: web/generic/xs-leaks
technique: file-url-stylesheet-css-parse-injection-local-file-leak
tags:
- web
- xs-leaks
- css-injection
- chrome
- file-url
- local-file-read
- getcomputedstyle
- chromium-788936
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1426
  verified_at: '2026-12-20T13:34:43+08:00'
  notes: 已对照原文与图01核对：file:// 无 Content-Type 当 CSS 解析、cookie 注入 *{--:bar=1337 + getComputedStyle 读取、file-massaging 与 }]) 闭块、三 PoC（Current Session / Local Storage leveldb / cookiemonster）、Chrome stable 62 与 Canary 64 测试范围均与原文一致；PoC 片段取自原文，附件未随转载（未实测）。
url: /docs/web/generic/xs-leaks/web-generic-xs-leaks-chrome-file-url-stylesheet-css-parse-local-file-leak/
draft: false
kb_aliases:
- CSS 解析泄露本地文件
- file:// stylesheet 读取本地文件
- Chromium 788936
- 本地 HTML CSS 注入读本地文件
- getComputedStyle 自定义属性泄露
- CSS file-massaging 文件按摩
- Chrome 本地文件 CSS 泄露
---

## 一句话结论

Chrome 对 `file:///` 资源不定义 Content-Type，本地 HTML 的 `<link rel="stylesheet" href="...">` 指向任意本地文件时，浏览器不按 MIME 而把文件内容当 CSS 解析；若攻击者能向一个固定（或可预测）路径的本地文件注入少量字节（Chrome 的 SQLite 数据库正好满足），注入内容即可成为 CSS 自定义属性声明，再由 `getComputedStyle(document.body).getPropertyValue('--…')` 读出——从而跨域泄露本地文件内容。前提是诱使受害者打开一个本地恶意 HTML（强制下载、本地 PDF 跳转、邮件附件等）。

## 原理

- **两个前提（原文）**：① 敏感文件位于固定（或可预测）路径；② 攻击者能向该文件注入内容。Chrome 的 SQLite 数据库（Cookies、Local Storage leveldb、Current Session 等）同时满足——攻击者可从普通网页写入 cookie/localStorage 等，Chrome 会在几分钟后落盘到固定路径；本地恶意 HTML 用相对路径即可访问到（如从 `~/Downloads/` 打开时 `../Library/Application Support/Google/Chrome/Default/Cookies`）。
- **file:// 无 Content-Type → 当 CSS 解析**：来自 `file:///` 的资源没有定义 Content-Type，恶意页面加载任意本地资源为 stylesheet 时，浏览器独立于 MIME 类型把它当 CSS 解析。Chrome 疑似用文件扩展名当 MIME，解析到“错误资源”时会弹出警告“资源被解析成样式表，但是被传输的 MIME 类型是 text/html”——这条警告反而暗示不要用 `file://` 去探测主机文件。原文称这是 Chromium issue 419383 的小变体（本漏洞为 issue 788936）。
- **CSS 注入 → 自定义属性读取**：攻击者在普通网页执行 `document.cookie = "foo{}*{--:bar=1337"`，几分钟后该值写入 Chrome 的 SQLite Cookies 库。本地恶意 HTML 用 `<link rel="stylesheet" href=".../Cookies">` 加载该库，CSS 解析器把注入的 `*{--:bar=1337` 解析成对 `*` 设置自定义属性 `--`（值为 `bar=1337`），`getComputedStyle(document.body).getPropertyValue('--')` 即可读出。
- **为什么经常不可靠 / file-massaging**：目标文件巨大，无法控制 payload 前后出现什么字节，一些字节会破坏 CSS 解析。原文用“file-massaging（文件按摩）”提高成功率：用 `}])` 之类字符提前关闭所有未闭合的块、判定 CSS 解析器是否处于合适状态；并按目标文件编码特点调整 payload（UTF-16 可减少解析中断）。
- **三个 PoC 场景（原文）**：
  - **PoC 1 跨域重定向泄露（redir.html）**：目标 `~/Library/Application Support/Google/Chrome/Default/Current Session`（包含当前会话的请求信息）；其中一部分信息是 UTF-16 编码（可减少解析中断），且 iframe 中的请求被很完整地收集到父类请求中 → 可用 iframe 跨域读到重定向的结果；只需在 payload 中添加 `}])` 提前关闭所有块，判断 CSS 解析器是否处于适当状态。
  - **PoC 2 本地存储 SQLite 泄露（localstorage.html）**：目标 `~/Library/Application Support/Google/Chrome/Default/Local Storage/leveldb/`；数据被直接存储、二进制内容完全可控 → 把 payload 编码成 UTF-16 即可被 CSS 解析器解析；文件名数字自增 → 可爆破文件名直到读到注入的内容，从而泄露其他网站和插件的敏感信息。
  - **PoC 3 cookie 怪物（cookiemonster.html）**：cookie 值被 AES-128-CBC 加密存入 SQLite，且 cookie 不支持 NULL 字节、不能用 UTF-16 直接编码 payload → 需要额外构造（见变体与关联卡）；另外 SQLite 新分配空间从下往上填充（新 cookie 物理位置在旧 cookie 之前），而 CSS 从上往下解析，这有利于泄露已存在的旧 cookie。
- **验证范围**：原文在 Chrome stable 62 与 Canary 64（Linux、OSX）上测试成功（POC 文件与成功截图作为原文附件，未随本文转载）。

## 触发条件

- 受害者打开一个本地恶意 HTML 文件（攻击者可用强制下载、从本地 PDF 中跳转、邮件附件等方式诱骗）；
- 目标敏感文件位于固定或可预测路径，本地 HTML 能通过相对路径 `file://` 访问；
- 攻击者能向该文件注入内容（可经 web 写入的数据如 cookie/localStorage/请求记录，或其他本地可写文件）；
- Chrome 存在该行为（原文在 stable 62 / Canary 64 验证；Chromium issue 788936）；
- 需处理 CSS 解析中断（块闭合、编码、payload 相对位置），成功率不稳定。

## 利用步骤

1. 选定可在固定路径写入的可控内容作为注入载体（Chrome Cookies / Local Storage / Current Session 等）。
2. 从网页写入注入 payload（如 cookie 值带 `*{--:...}`，localStorage 数据用 UTF-16 编码）。
3. 等待 Chrome 把数据落盘（cookie 需几分钟）。
4. 诱导受害者打开本地恶意 HTML，用 `<link rel="stylesheet" href="相对路径指向本地文件">` 把目标文件当 CSS 加载。
5. 用 `getComputedStyle(document.body).getPropertyValue('--...')` 读出自定义属性，得到本地文件中 payload 附近的数据（如 UTF-16 的其他 cookie/会话内容）。
6. 用多个 payload / `}])` 等字符对抗 CSS 解析中断并反复尝试；拿到泄露内容后继续解码（UTF-16、V10 前缀密文等）。

## PoC

```html
<!-- 攻击者在互联网上的任意页面：注入可被落盘的 CSS 片段 -->
<script>document.cookie = "foo{}*{--:bar=1337";</script>
<!-- 几分钟后写入 Chrome 的 SQLite Cookies 数据库 -->

<!-- 受害者本地的恶意 HTML（例如放到 ~/Downloads/ 后打开） -->
<link rel="stylesheet" href="../Library/Application Support/Google/Chrome/Default/Cookies">
<script>
  var leak = getComputedStyle(document.body).getPropertyValue('--');
  alert(leak);   // 读出本地 Cookies 数据库里被解析出的自定义属性值
</script>
```

## 变体与关联

- [[web-generic-xs-leaks-chrome-cookie-aes-cbc-ciphertext-utf16-css-payload]]：PoC 3 的 cookie 加密值构造——用选明文搜索 AES-CBC 密文块，让存储密文按 UTF-16 解析成合法 CSS payload。
- CSS 注入属性选择器外带（如 [[web-generic-xs-leaks-css-attribute-selector-exfil]]、[[web-generic-xs-leaks-css-custom-property-var-fallback-exfil]]）：同属“CSS 注入泄露”，但那一类靠属性选择器 + 外部请求带出 DOM 中的秘密；本卡利用浏览器把本地文件当 CSS 解析 + getComputedStyle 读自定义属性，泄露对象是本地磁盘文件内容。
- 其它浏览器 file:// 本地文件读取类：[[web-generic-xss-edge-webnote-blob-history-file-origin-spoof-local-file-read]]。
- 原文称该漏洞是 Chromium issue 419383 的变体。

## 检测与防御

- 原文建议：在配置文件名前加随机字符串（Firefox 有类似方式），增加攻击者定位难度；Firefox 的 CSS 字符串解析遇到 NULL 字节即停止，可减少泄露；Linux 上用每个系统独一无二的加密 key。
- 通用防御：升级 Chrome；限制不可信的本地 HTML 对配置目录/任意本地文件的 stylesheet 加载；对 `file://` 页面禁用子资源加载或做源隔离；用户不随意打开下载目录中的本地 HTML。
