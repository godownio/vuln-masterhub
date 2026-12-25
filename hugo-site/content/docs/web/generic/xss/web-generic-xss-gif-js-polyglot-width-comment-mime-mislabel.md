---
id: web-generic-xss-gif-js-polyglot-width-comment-mime-mislabel
title: GIF/JavaScript polyglot：把 GIF 宽度字段设为 10799（0x2A2F，小端字节 2F 2A 即 /*）让 GIF 头开启 JS 块注释，0x3B 终止符后接 */=1; 与 JS 代码，再用 script 标签加误导 MIME 加载执行
type: scenario
domain: web
path: web/generic/xss
technique: gif-js-polyglot-width-comment-script-mime-mislabel
tags:
- xss
- polyglot
- gif
- javascript
- mime-type
- content-type
- script-tag
- browser-security
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1393
  verified_at: '2026-12-19T20:15:13+08:00'
  notes: 已对照原文核对：宽度10799(0x2A2F 小端2F2A=/*)、0x3B后追加*/=1;与JS、<script src>+误导MIME(application/octet-stream)两前提、Imgur回image/gif被Chrome拒绝、PoC汇编与SimpleHTTPServer代码与原文一致；受影响版本原文未给未填；未实测
url: /docs/web/generic/xss/web-generic-xss-gif-js-polyglot-width-comment-mime-mislabel/
draft: false
kb_aliases:
- GIF/JavaScript polyglot
- GIF JS polyglot
- jsgif polyglot
- GIF 图片 当 JS 执行
- GIF 宽度字段 注释
- 误导 MIME 类型 执行脚本
- application/octet-stream 绕过 image/gif
---

## 一句话结论

用一个合法 GIF89a 文件做 JavaScript polyglot：把逻辑屏幕描述符的宽度字段写成 10799（0x2A2F，小端字节 0x2F 0x2A 即 `/*`），当浏览器把它当脚本解析时 `GIF89a` 之后立刻进入块注释、整个 GIF 内容被注释掉；再在 GIF 结束符 `0x3B` 之后追加 `*/` 关闭注释、`=1;` 把开头的 `GIF89a` 标识符补成合法赋值、后面跟任意 JS 代码。该 `.gif` 通过 `<script src="...gif">` 加载且服务器返回可执行的误导 MIME（如 `application/octet-stream`）时即被执行；若托管方按扩展名返回 `image/gif`，Chrome 会以 `MIME type ('image/gif') is not executable` 拒绝执行。

## 原理

- **polyglot**：一段同时被两种（以上）语言视为合法内容的代码；本卡是 gif/javascript polyglot——同一文件按 GIF 解析是合法图片，按 JavaScript 解析是可执行脚本。
- **GIF 头布局**：`GIF89a`（6 字节）之后紧跟 Logical Screen Descriptor：宽度 2 字节小端 + 高度 2 字节小端 + 打包字段/背景色/宽高比 3 字节。`GIF89a` 本身是合法的 JavaScript 标识符，而其后紧邻的两字节就是宽度字段。
- **宽度 = 10799 的由来**：10799 = 0x2A2F，小端写入为字节 0x2F 0x2A，正好是 ASCII `/*`。JS 解析器读到 `GIF89a/*...` 时，`/*` 开启块注释，把 GIF 剩下的字节（高度、GCT、图像描述符、LZW 数据……）全部注释掉。按 GIF 解析时它只是宽度超大（10799）的普通图片，浏览器照常渲染（只是很宽）。（生成代码的汇编注释把该值写成 2f2a，是按大端读的笔误；10799 的十六进制是 0x2A2F，小端字节为 2f 2a 才是 `/*`。）
- **收尾三件套**：GIF 以 `0x3B`（trailer）结束后依次追加 `*/`（关闭块注释）、`=1;`（让注释前残留的 `GIF89a` 标识符组成合法赋值语句 `GIF89a=1;`，非严格模式下给未声明变量赋值不报错）、以及 JS 载荷。JS 视角全文即 `GIF89a/*...*/=1;alert("haxx");`。
- **约束**：块注释体（整个 GIF 部分）内不能出现 `*/` 字节对，所以要用极简 GIF（无多余数据）；块注释内出现 NUL/换行等字节无妨。
- **两个执行前提**：(1) 该文件必须用 `<script>` 标签解析，而不是 `<img>`；(2) 服务器必须送误导性 MIME 类型（可执行类型）。这意味着光靠热链别人的图床不行，通常要自己有可控服务器或可控 Content-Type 的端点。
- **浏览器的类型判定**：浏览器确定文件类型时基本不会沿用之前的类型记录，顶多按扩展名和魔术字节核对；同时它又过于信任服务器给的 MIME。`<script>` 响应声明 `image/gif` 时 Chrome 报 `Refused to execute script from '...' because its MIME type ('image/gif') is not executable`；服务器把 `.gif` 标成 `application/octet-stream` 时则会执行。
- **攻击动机**：图片热链/任意图片引用类功能允许指向攻击者可控的图片地址；普通换图只能换显示内容，而 polyglot 让“图片文件本身”能作为脚本执行——可配合只按扩展名放行图片的上传过滤或只放行图片域的 CSP（参考文献的 jsgif 方向）使用。

## 触发条件

- 页面里能出现指向攻击者可控链接的 `<script src>` 标签（HTML 注入点、可控模板或允许自定义脚本地址的功能）；只有 `<img>` 不足以执行。
- 该链接返回 `.gif` 内容时 `Content-Type` 是可被当脚本执行的非图片类型（`application/octet-stream`、`text/javascript`、`application/javascript` 等），而非 `image/gif`；响应也不带阻断嗅探的 `X-Content-Type-Options: nosniff` 之类限制。
- `.gif` 按上述 polyglot 构造，且 GIF 数据区不包含 `*/` 字节对。

## 利用步骤

1. 手工或写汇编生成 polyglot：`GIF89a` + 宽度 `dw 10799`（小端 2F 2A = `/*`）+ 高度（如 100）+ GCT 标志/背景色/宽高比（0,0,0）+ 图像描述符 `0x2C` + 坐标与宽高 + 打包 0 + LZW 最小码长 2 + 数据 0 + 结束符 `0x3B`。
2. 在 `0x3B` 之后追加 `*/`、`=1;` 与 JS 载荷（如 `alert("haxx");`），用 `yasm ./gifjs.asm -o img.gif` 编译。
3. 把 `img.gif` 放到可控服务器，并让该链接的响应头 `Content-Type` 为可执行类型（如 `application/octet-stream`）；Python `SimpleHTTPServer` 下覆写 `Handler.extensions_map['.gif'] = 'application/octet-stream'` 即可。
4. 页面中加入 `<script src=".../img.gif"></script>`；同页放一个 `<img src="img.gif">` 可同时验证它作为图片也正常显示。
5. 浏览器加载执行，JS 运行（本地 `index.html` 打开即弹 `alert`）。
6. 若托管方按扩展名回 `image/gif`（如图床），浏览器拒绝并报上述 MIME 错误，需换自控端点或可控 Content-Type 的存放点。

## PoC

```asm
; gifjs.asm  — 生成同时是 GIF 与 JavaScript 的文件：yasm gifjs.asm -o img.gif
WIDTH  equ 10799        ; 0x2A2F，小端两字节 2F 2A = "/*"（汇编注释里的 2f2a 是字节序笔误）
HEIGTH equ 100

db 'GIF89a'
    dw WIDTH, HEIGTH
db 0                    ; GCT 标志 / 背景色 / 宽高比
db 02ch                 ; Image descriptor
    dw 0, 0
    dw WIDTH, HEIGTH
    db 0
db 2                    ; LZW minimum code size
db 0
db 3bh                  ; GIF terminator（GIF 到此结束）
; ↓ 以下进入 JS 区
db '*/'                 ; 关闭 /* 块注释
db '=1;'                ; 与开头 GIF89a 组成合法语句 GIF89a=1;（非严格模式）
db 'alert("haxx");'     ; 实际载荷
```

```python
# 用可控 Content-Type 的服务提供 polyglot（Python 2 SimpleHTTPServer）
import SimpleHTTPServer, SocketServer
PORT = 8000
class Handler(SimpleHTTPServer.SimpleHTTPRequestHandler):
    pass
Handler.extensions_map['.gif'] = 'application/octet-stream'   # 误导 MIME
httpd = SocketServer.TCPServer(("", PORT), Handler)
httpd.serve_forever()
```

```html
<!-- 测试页：img 显示正常，script 把它当 JS 执行 -->
<img src="img.gif">
<script src="img.gif"></script>
```

## 变体与关联

- 关联：[[web-generic-xss-csp-self-uploaded-js-same-origin-script]]（上传任意 JS 后以 `<script src>` 同源执行绕过 CSP）、[[web-generic-file-upload-mime-sniffing-no-content-type-xss]]（上传文件缺 Content-Type 被浏览器嗅探成 JS/HTML 执行）、[[web-generic-xss-eval-url-data-uri-js-syntax-polyglot]]（JS 语法 polyglot 的另一类：data URI 载荷同时是合法地址与合法 JS）。
- 变体：同思路的 JPEG/JS polyglot（用 JPEG 字段构造 JS 注释）以及用 jsgif polyglot 绕过只放行图片域 CSP 的用法（出处参考文献所指方向，本卡不展开）。
- 变体：把图片其它数值字段（尺寸、调色板项等）选成 ASCII 注释符/运算符的其它图片 polyglot。
- 边界：需要 `<script src>` + 可执行 MIME 两个条件同时满足；按扩展名回 `image/gif` 的托管方会被浏览器拒绝；现代浏览器对 `<script>` 的 MIME 检查与 `X-Content-Type-Options: nosniff` 会挡住此路径。

## 检测与防御

- 服务端：上传/图床/热链服务按内容（魔术字节）判定类型并强制返回正确的 `image/*` Content-Type，附加 `X-Content-Type-Options: nosniff`；不允许把 `.gif` 等图片后缀标成 `application/octet-stream` 或脚本类型。
- 页面：对可注入的 `<script src>` 做白名单，`script-src` 只放可信源；不要让图片域能加载脚本（防 jsgif 型 CSP 绕过）。
- 检测：响应中图片后缀却返回可执行类型的日志；GIF 宽度为 10799（0x2A2F）等异常宽度、以及 `0x3B` 后出现 `*/` / `=1;` / JS 关键字的图片文件特征扫描。
