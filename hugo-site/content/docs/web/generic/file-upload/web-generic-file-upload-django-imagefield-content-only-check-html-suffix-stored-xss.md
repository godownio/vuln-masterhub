---
id: web-generic-file-upload-django-imagefield-content-only-check-html-suffix-stored-xss
title: Django ImageField 只校验文件内容为图片、不校验后缀：上传「GIF 内容 + .html 后缀」文件，同源访问按 HTML 渲染执行存储型 XSS
type: scenario
domain: web
path: web/generic/file-upload
technique: django-imagefield-content-check-html-suffix-xss
tags:
- web
- file-upload
- xss
- stored-xss
- django
- imagefield
- extension-check
- html
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1525
  verified_at: '2026-12-22T10:57:25+08:00'
  notes: 已对照原文核对：Django ImageField 只校验内容不校验后缀、GIF 内容+.html 后缀、访问 a.html 成功执行、validators 修复均与原文一致；原文未给出完整请求报文，9 张外链图未下载，PoC 为最小构造。
url: /docs/web/generic/file-upload/web-generic-file-upload-django-imagefield-content-only-check-html-suffix-stored-xss/
draft: false
kb_aliases:
- Django ImageField 不校验后缀
- ImageField html 后缀 XSS
- Django 上传 HTML 存储型 XSS
- 图片内容校验 后缀绕过
- 图片马 html 后缀
- ImageField validators 后缀检查
---

## 一句话结论

Django 的 `ImageField` 只校验上传文件的内容能否被识别为图片，不校验文件扩展名；把内容为合法 GIF、文件名后缀为 `.html` 的文件上传到这类字段，文件会按 `.html` 保存并由服务器以 `text/html` 返回，浏览器访问时按 HTML 解析并执行其中的脚本，形成同源存储型 XSS（若服务器还支持 SSI/PHP 等语法，可能进一步升级为服务端问题）。

## 原理

- Django 的 `models.ImageField` 配套表单字段 `forms.ImageField` 在 `to_python()` 里用 Pillow 的 `Image.open(file)` + `image.verify()` 判断上传内容是否为图片；这一步只看文件内容，不检查 `filename` 的扩展名。原文的表述是「Django 只检查用户上传的文件内容是否是图片，而不会检查文件后缀是否是图片后缀」。
- 保存时 Django 默认沿用上传文件的名字/后缀，因此 `a.html` 会以 `.html` 落盘在媒体/上传目录（如 `MEDIA_ROOT`）。
- 服务器与浏览器判定文件类型看的是扩展名/服务器按扩展名给出的 `Content-Type`，而不是文件内容：`.html` 被按 `text/html` 返回，浏览器就会把整个文件当 HTML 文档解析，文件里的 `<script>`、`<img onerror>` 等都会执行——这就是同源存储型 XSS。
- 攻击者只需让文件「内容能通过图片校验」且「后缀是浏览器会按 HTML 解析的类型」：例如合法 GIF 文件（`GIF89a...`）后追加 HTML/JS 载荷，文件名为 `a.html`。原文实测：上传后「访问 a.html，成功执行」。
- 原文提示的升级面：若服务器支持 SSI 或 PHP 等语法（如解析 `.shtml`/`.php`），同类问题可能上升为服务端漏洞。

## 触发条件

- 使用 Django 的项目中存在接收用户上传的 `ImageField`（头像、附件图片等），且把文件保存到可被 Web 访问的目录（同源）。
- 上传校验依赖 ImageField 默认的「内容为图片」校验，未额外校验扩展名白名单。
- 落盘时保留用户原始扩展名（Django 默认行为），且未对上传目录做禁止脚本执行/独立域隔离。
- 攻击者可提交自定义文件内容与文件名。

## 利用步骤

1. 找到接受图片上传的 Django 表单/接口（原文模型示例：`Attachment.photo = models.ImageField(...)`）。
2. 构造一个能通过 `Image.open`/`verify()` 的合法 GIF 文件，在文件尾部追加 HTML/JS 载荷（如 `<script>alert(document.domain)</script>`）。
3. 把文件命名为 `a.html` 上传。
4. 从响应或存储路径得到文件 URL（如 `/media/.../a.html`），用浏览器访问。
5. 浏览器按 `text/html` 解析并执行脚本（原文：访问 a.html，成功执行）；同源下可读非 HttpOnly Cookie、以受害者身份发请求等。

## PoC

原文未给出完整请求报文，仅给出模型定义与结论：

```python
class Attachment(models.Model):
    name = models.CharField('名称', blank=True, null=True, max_length=256)
    photo = models.ImageField('图片', blank=True)
```

最小构造（需为合法 GIF 且尾部追加 HTML/JS 载荷）：

```text
文件名: a.html
内容:   GIF89a...（合法 1x1 GIF 字节） + <script>alert(document.domain)</script>
```

上传后访问落盘 URL 即可触发。

## 变体与关联

- 变体：后缀换成 `.htm`/`.xhtml`/`.shtml`（若服务器支持 SSI）等浏览器按 HTML/XML 解析的类型；内容也可用 JPEG/PNG 头 + HTML（图片马）。
- 关联：[[web-generic-file-upload-imageio-polyglot-arbitrary-extension]]（Java `ImageIO.read` 内容校验 + 保留后缀 → `.html` XSS，同型手法）、[[web-generic-file-upload-html-static-stored-xss]]、[[web-generic-file-upload-upload-blacklist-miss-html-family-stored-xss]]、[[content-type-confusion-html-xss-upload]]（同属上传 → 同源 HTML 存储型 XSS）。
- 边界：上传目录若独立域名、强制 `Content-Disposition: attachment` 或禁止脚本/HTML 渲染，XSS 影响会降低；原文未给具体 Django 版本，属框架默认行为。

## 检测与防御

- 在 `ImageField` 上加 `validators` 校验扩展名白名单（原文：`photo = models.ImageField('图片', validators=[check_image_extension], null=True, blank=True)`，在 `check_image_extension` 中检查文件后缀）。
- 落盘文件名由服务端重新生成并把扩展名绑定到内容类型；上传目录使用独立域名或对象存储，响应加 `X-Content-Type-Options: nosniff`。
- 检测：上传请求中文件内容为图片但文件名后缀为 `.html/.htm/.shtml` 等；上传目录出现可访问的 HTML 文件。
