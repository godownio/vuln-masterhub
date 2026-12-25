---
id: web-generic-file-upload-content-encoding-deflate-firewall-bypass
title: '上传请求伪造 Content-Encoding: deflate/gzip 头（body 不压缩）：本地防火墙跳检，后端按明文 multipart 落盘'
type: scenario
domain: web
path: web/generic/file-upload
technique: content-encoding-header-spoof-bypass
tags:
- web
- file-upload
- waf-bypass
- content-encoding
- deflate
- gzip
- webshell
severity: medium
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-17'
verification:
  verified_by: verifier-V880
  verified_at: '2026-11-17T00:38:58+08:00'
  notes: 已对照原文与17张图核对；重要修正：原图成功请求Content-Length=741与未加头请求相同、Burp原文body仍为可读multipart边界/表单头，说明作者只加Content-Encoding头并未压缩body，后端(PHP 5.6.31/nginx)忽略该头按明文解析；worker原卡'压缩请求体+服务端解压'与原文不符，已改写为Content-Encoding头欺骗；云WAF仍461拦截、Accept-Encoding无效等边界与原文一致；未复现
url: /docs/web/generic/file-upload/web-generic-file-upload-content-encoding-deflate-firewall-bypass/
draft: false
kb_aliases:
- Content-Encoding 头欺骗绕过上传检测
- 只加 deflate 头不压缩 body
- 伪造压缩编码绕 WAF
- deflate 头绕过 webshell 内容检测
---

## 一句话结论

当上传点前置的本地防火墙只做明文内容检测时，给 multipart 上传请求只添加 `Content-Encoding: deflate`（或 `gzip`）请求头、body 保持明文不压缩，防火墙看到编码声明后不解码/放弃检测而放行；后端 PHP/Apache 不处理请求侧 `Content-Encoding`，仍按明文 multipart 解析，WebShell 原样落盘为 .php 并可执行。原图可确认 body 未压缩：成功请求的 `Content-Length` 与未加头的同一请求相同（741），Burp 原文中 body 仍以 `------WebKitFormBoundary...`、`Content-Disposition: form-data` 明文显示。

## 原理

- HTTP 语义中 `Content-Encoding` 表示消息体已应用的编码，但检测设备与业务后端对"请求侧 Content-Encoding"的支持并不一致：本地防火墙/IPS 遇到 `deflate`/`gzip` 声明后，要么未实现请求体解码而直接放行，要么解码失败按 fail-open 处理，内容检测被整体跳过。
- 后端 PHP 的 rfc1867 multipart 解析不读取 `Content-Encoding` 头，头里有 deflate 声明也照常按明文解析 body；因此头与 body "名不副实"时，防火墙看到的是"压缩不可检"，后端看到的仍是正常 multipart。（原文环境：响应 `Server: nginx`、PHP 5.6.31。）
- 文章成功请求的 body 在 Burp 原文中仍为可读的 multipart 边界与表单头，`Content-Length: 741` 与未加头时一致，说明作者只加了头、并未真正压缩；这是它与"真正压缩请求体"手法的关键区别。
- 本手法只对本地防火墙有效，对云 WAF 无效：实测同一请求经域名走云 WAF 时仍被 461 拦截，必须先通过 Host 碰撞等方法直连源站真实 IP 才能生效。
- 文章同时验证 `Accept-Encoding` 的旧技巧已失效（只加 `Accept-Encoding: deflate` 时上传被连接重置）；起作用的是请求侧 `Content-Encoding`，`deflate` 与 `gzip` 两种取值均可。

## 触发条件

- 已能直连源站真实 IP（云 WAF 仍在前置时该绕过不生效，实测 461）。
- 本地防火墙/IPS 对带请求侧 `Content-Encoding` 的 body 跳过检测，或不解码该编码而 fail-open 放行。
- 后端不处理请求侧编码头，按原始明文 body 解析 multipart（PHP/Apache 默认即如此）。
- 上传点允许落盘可执行脚本，且上传目录可解析 .php。

## 利用步骤

1. 先通过 Host 碰撞等方法直连源站真实 IP（否则请求在云 WAF 处被 461 拦下）。
2. 在 Burp 中拦上传请求，保持 multipart `Content-Type`、boundary、body 明文与 `Content-Length` 全部不变。
3. 只添加一个请求头：`Content-Encoding: deflate`（实测 `gzip` 亦可）。
4. 发送请求。对照测试：同一请求不加该头时被防火墙拦截（连接重置）；加头后返回 200 与上传路径（形如 `/imgextra/20210910/<hash>.php`）。
5. 访问该 .php 文件确认执行（文章以 phpinfo 验证成功，后续只受 disable_functions 限制）。

## PoC

Burp 中仅新增请求头（body 保持原样明文）：

```http
POST /admin/user/update.html HTTP/1.1
Host: <源站IP>
Content-Type: multipart/form-data; boundary=----WebKitFormBoundary9C1pxmSimWGQH21
Content-Encoding: deflate
Content-Length: <原明文 body 长度，保持不变>

------WebKitFormBoundary9C1pxmSimWGQH21
Content-Disposition: form-data; name="Filedata"; filename="2.php"
Content-Type: image/jpeg

<?=phpinfo();?>
------WebKitFormBoundary9C1pxmSimWGQH21--
```

脚本等价写法（requests 默认不修改 body，只加头）：

```python
import requests

body = (b'------X\r\n'
        b'Content-Disposition: form-data; name="Filedata"; filename="2.php"\r\n'
        b'Content-Type: image/jpeg\r\n\r\n'
        b'<?=phpinfo();?>\r\n'
        b'------X--\r\n')

r = requests.post("http://<源站IP>/admin/user/update.html",
                  data=body,  # 明文，不压缩
                  headers={"Content-Type": "multipart/form-data; boundary=----X",
                           "Content-Encoding": "deflate"})
print(r.status_code, r.text)
```

## 变体与关联

- `Content-Encoding: gzip` 同样实测有效（原图 17）；其他少见编码值（br、zstd）可类比尝试，取决于防火墙对未知编码的处理。
- 与「Content-Encoding 压缩请求体绕过 WAF 请求体检查」（web-generic-http-smuggling-content-encoding-request-body-waf-bypass）同属"检测设备与后端对 Content-Encoding 处理不一致"家族：那条是真压缩、后端解压执行；本条是 body 明文、后端忽略头，触发条件与 PoC 不同。
- 与本篇的 Host 碰撞找源站卡片组成完整链：先直连源站绕云 WAF，再用伪造编码头绕本地防火墙。
- 边界：防火墙若无视编码声明仍检测原文、完整解码后检测，或对解码失败直接拦截，则手法失效；后端对未知请求编码返回 415 时也失效。

## 检测与防御

- 网关/防火墙：对请求侧 `Content-Encoding` 做规范处理——支持则完整解压后检测并保证与后端看到同一份内容，不支持则直接返回 415，不能"看到编码头就跳过检测"或解码失败放行。
- 后端：与网关约定统一处理请求侧编码；上传点对文件内容做独立检测（不依赖前置设备）；落盘目录禁止脚本执行。
- 检测：`Content-Encoding` 头存在但 body 无法按该格式解码（解压失败/魔数校验失败）是强特征；同一来源大量带编码头但 body 为明文 multipart 的上传请求应告警。
