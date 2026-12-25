---
id: web-generic-file-upload-ie-edge-content-sniffing-special-ext-xss
title: 图片白名单上传 + 特殊字符扩展名：IE/Edge 内容嗅探把 GIF8 伪装的 HTML 当页面执行
type: scenario
domain: web
path: web/generic/file-upload
technique: ie-edge-content-sniffing-upload-xss
tags:
- web
- file-upload
- xss
- stored-xss
- mime-sniffing
- content-sniffing
- ie
- edge
- extension-bypass
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1267
  verified_at: '2026-12-14T19:25:27+08:00'
  notes: 已对照原文核对原理、触发条件与PoC；触发依赖IE/EdgeHTML内容嗅探，Chromium/Firefox不受影响；原文未标注受影响版本
url: /docs/web/generic/file-upload/web-generic-file-upload-ie-edge-content-sniffing-special-ext-xss/
draft: false
kb_aliases:
- IE/Edge 内容嗅探 XSS
- 特殊字符扩展名绕过
- GIF8 伪装 HTML
- 图片上传存储型 XSS
- content sniffing stored XSS
- 上传点嗅探打 XSS
---

## 一句话结论

上传点只校验文件头前 4 字节并按白名单判定扩展名、却把扩展名中的特殊字符原样保留到存储文件名时，攻击者上传「`GIF8` 魔数 + HTML/JS」的文件并让其在 IE/Edge（EdgeHTML）中打开，浏览器因无法识别怪异扩展名而做内容嗅探，将文件按 `text/html` 渲染，在同源下执行脚本，形成存储型 XSS。

## 原理

- 上传过滤函数通常只检查文件头的前 4 个字节（JPEG `FF D8 FF DB`、GIF `GIF8`、PNG `\x89PNG`）。完整的 GIF 头应为 8 字节 `GIF89a`/`GIF87a`、PNG 为 8 字节 `\x89PNG\r\n\x1a\n`，但服务端往往只比对短前缀，因此「4 字节图片魔数 + 任意 HTML」可以通过内容校验。
- 扩展名判定存在两个漏洞点：其一，应用取最后一个 `.` 之后的部分作为扩展名，且在白名单比对前会忽略/剥离特殊字符（如引号），`badfile.''gif` 被判定为合法图片；其二，校验通过后应用按原样保留扩展名重命名存储，于是落地文件名形如 `<随机串>.''gif`，扩展名不是浏览器认识的 `.gif`。
- IE/Edge（EdgeHTML）默认开启 MIME/内容嗅探：对无法按扩展名确定类型的响应，会读取响应体内容，发现 `<html>` 等标签就按 `text/html` 解析并执行内联脚本。微软不认为该嗅探行为是浏览器漏洞。相比之下 Firefox/Chrome 会校验完整文件头，且对无法渲染的图片做 pre-wrap 处理，把源码当文本展示，不执行。
- 由于上传文件与业务站点同源，脚本可读取 Cookie/localStorage、以受害者身份调用接口，构成完整的存储型 XSS 而非仅内容伪装。

## 触发条件

- 上传点对文件内容只校验短魔数（前 4 字节），图片白名单只覆盖 gif/png/jpg/jpeg。
- 扩展名取自最后一个点之后、白名单判断时容忍特殊字符，且存储时保留这些特殊字符（如 `.''gif`），使浏览器无法把它当作图片扩展名。
- 上传文件落在业务同源、可直接访问的目录，响应可被浏览器打开。
- 受害者使用 IE 或 EdgeHTML 版 Edge 访问该文件 URL；Chrome/Firefox 及 Chromium 版 Edge 不受影响。

## 利用步骤

1. 上传正常图片，确认文件被存储在业务同源目录，记录返回的访问路径。
2. 上传 `.html` 等后缀确认存在白名单，再用 Burp Intruder 等枚举允许的扩展名；注意速率限制/封 IP，可改为手动小批量尝试。
3. 验证扩展名解析特性：`badfile.''gif` 能上传成功而 `badfile.foo"gif` 不行，说明扩展名比对会容忍部分特殊字符且存储时原样保留。
4. 构造 payload：文件体以 `GIF8` 开头，紧跟 `<html><script>alert(document.domain)</script></html>`，文件名用 `badfile.''gif`，Content-Type 声明为图片。
5. 上传成功后得到形如 `/UploadFiles/.../<随机串>.''gif` 的 URL，用 IE/Edge 打开，脚本执行。
6. 把 payload 换成窃取 Cookie/同源接口数据的 JS，将 URL 投递给使用 IE/Edge 的目标完成利用。

## PoC

无独立 PoC 脚本；最小上传请求（原文验证形态）：

```http
POST /upload HTTP/1.1
Host: victim.example
Content-Type: multipart/form-data; boundary=----x

------x
Content-Disposition: form-data; name="upload"; filename="badfile.''gif"
Content-Type: image/png

GIF8
<html><script>alert('XSS is easy');</script></html>
------x--
```

响应返回存储路径 `.../<随机串>.''gif`；在 IE/Edge 中访问该 URL 触发弹窗。对照实验：同一内容存为纯 `.gif` 时 IE/Edge 按文本显示源码不执行；4 字节 `GIF8` 头在 Firefox/Chrome 中无法渲染为图片，源码以 pre-wrap 文本展示。

## 变体与关联

- 变体：把扩展名换成其他浏览器不认识的形态（尾随点、多余点、特殊字符混入），只要能过白名单且被原样保留即可。
- 变体：魔数换成 JPEG `FF D8 FF DB` 或 PNG `\x89PNG` 前缀，配合相应图片扩展名做同样的内容伪装。
- 关联：[[web-generic-file-upload-mime-sniffing-no-content-type-xss]]（服务端漏发 Content-Type 导致 Chrome 嗅探为 HTML；本卡是服务端按图片扩展名返回时 IE/Edge 仍做内容嗅探，触发条件与浏览器环境不同）。
- 关联：[[content-type-confusion-html-xss-upload]]（改 multipart Content-Type 让文件以 text/html 回显；本卡不依赖服务端回显类型，靠浏览器嗅探）。
- 边界：Chromium 版 Edge、Chrome、Firefox 不受影响；响应带 `X-Content-Type-Options: nosniff`、强制 `Content-Disposition: attachment` 或上传目录独立域名时链条不成立。

## 检测与防御

- 检测：上传文件名/扩展名含引号、尾随点等特殊字符；存储目录出现扩展名怪异且内容含 HTML 标签的文件；响应头缺少 `nosniff`；短时间有 IE/Edge UA 访问上传目录中的非图片扩展名文件。
- 防御：服务端校验完整文件头（GIF 8 字节、PNG 8 字节）并重新生成固定扩展名，丢弃用户提供的扩展名；响应统一加 `X-Content-Type-Options: nosniff`；上传内容强制 `Content-Disposition: attachment`；上传目录放在独立域名/独立源，避免与业务同源。
