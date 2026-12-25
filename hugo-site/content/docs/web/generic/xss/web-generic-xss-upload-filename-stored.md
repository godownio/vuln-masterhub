---
id: web-generic-xss-upload-filename-stored
title: 图片白名单上传但文件名未编码：附件/资料列表原样展示原始文件名形成存储型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: upload-filename-display-stored-xss
tags:
- xss
- stored
- file-upload
- filename
- metadata
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V915
  verified_at: '2026-11-17T17:37:41+08:00'
  notes: 已对照原文与图片05/06核对：multipart filename=<img src=1 onerror=alert(1)>.jpg、附件列表原样展示并弹窗，与原文截图一致；已将PoC表单字段名按图05由mFile修正为myFile。图片05中接口路径被打码，卡内/upload.do?module=attach为示意。dedup报告无duplicate，与上传HTML/SVG内容型XSS为不同根因。未验证点：未实机复现
url: /docs/web/generic/xss/web-generic-xss-upload-filename-stored/
draft: false
kb_aliases:
- 文件名 XSS
- 附件名存储型 XSS
- upload filename XSS
- 文件名未编码展示
---

## 一句话结论

上传接口把扩展名白名单做得很严、只允许图片，但把客户端提供的原始文件名存进数据库并在附件列表/资料页原样渲染，攻击者用 `<img src=1 onerror=alert(1)>.jpg` 这类文件名上传后，任何打开列表的人（常见是管理员）都会触发存储型 XSS。

## 原理

- **上传校验和展示编码是两件事**：服务端校验扩展名/Content-Type 只解决「文件能否被执行」，并不处理「文件名如何输出」。常见的实现是「文件用随机名落盘、原始文件名存库用于展示」——原始文件名是攻击者完全可控的字符串，展示页把它写进 HTML 时若用 `innerHTML`、模板未转义或直接字符串拼接，标签就被浏览器解析。
- **payload 藏进「看起来正常」的文件名**：`<img src=1 onerror=alert(1)>.jpg` 仍以 `.jpg` 结尾，能通过白名单；浏览器解析展示页时 `img` 标签加载失败触发 `onerror`。也可用 `"><svg onload=alert(1)>.png` 闭合属性后再注入标签。
- **文件系统限制的绕过**：Windows 不允许文件名含 `< > : " / \ | ? *`，此时常见两种情况仍可利用：一是后端只把原始文件名存入数据库、落盘用随机名（最普遍）；二是在 Linux 部署下文件名可含 `< > " '`。即使真实文件名被改写，展示用的元数据仍是原始值。
- **为什么是存储型且危害偏高**：恶意文件名随上传持久化在库中，每次列表/详情页渲染都会触发；能上传附件的往往是普通业务用户，而查看列表的常是管理员，等于一条低权限打高权限的路径。
- **与「上传 HTML 文件」的区别**：那条路要求上传目录可被 Web 访问且不限扩展名；本场景扩展名仍是图片，问题只出在文件名的输出编码。

## 触发条件

- 存在附件/图片/资料上传功能，且保存或展示「原始文件名」。
- 展示页把文件名写入 HTML 时未做实体编码（列表、详情、下载页、后台审核页均可能）。
- 文件名可包含 HTML 特殊字符（Linux 直接允许；Windows 下依赖「原始名入库、随机名落盘」的实现）。
- 页面无严格 CSP 阻止内联事件处理器。

## 利用步骤

1. 找上传入口，确认扩展名白名单（如仅 jpg/png/gif）与文件大小限制。
2. 用 Burp 修改 multipart 的 `filename="<img src=1 onerror=alert(document.cookie)>.jpg"` 上传，观察响应是否成功、服务端是否保留原始文件名。
3. 打开附件列表/资料展示页，确认文件名是否原样输出、是否弹窗。
4. 换成窃取 Cookie、以管理员身份发起请求或钓鱼的 payload；若列表只有管理员可见，则形成存储型盲打。
5. 若不弹窗，检查文件名是否被改写、展示层是否转义，或尝试 `"><svg onload=...>` 等属性闭合形式。

## PoC

multipart 请求（关键部分）：

```http
POST /upload.do?module=attach HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----abc

------abc
Content-Disposition: form-data; name="myFile"; filename="<img src=1 onerror=alert(1)>.jpg"
Content-Type: application/octet-stream

<二进制图片内容>
------abc--
```

列表页渲染结果（示意）：

```html
<tr><td><img src="/icon/jpg.png"><span><img src=1 onerror=alert(1)>.jpg</span></td>...</tr>
```

打开列表即执行 `alert(1)`。

## 变体与关联

- 变体（属性闭合）：`"><svg onload=alert(1)>.png`、`' onmouseover='alert(1)'.jpg`，适配文件名被放进 `title`、`alt`、链接文本等不同上下文。
- 变体（下载响应头）：文件名进入 `Content-Disposition` 时可能造成响应头注入或客户端解析问题，属于同一「文件名不可信」根因。
- 关联（上传内容型 XSS）：[[web-generic-file-upload-html-static-stored-xss]]（上传 HTML 落静态目录）、[[web-generic-file-upload-mime-sniffing-no-content-type-xss]]（缺 Content-Type 触发嗅探）。
- 关联（同类导入/展示型存储 XSS）：[[web-generic-xss-excel-import-cell-stored]]。
- 边界：展示层统一 HTML 编码或使用 `textContent` 时不成立；文件名被强制重命名且不展示原名时不可利用；Windows 服务端直接落盘的文件名会因非法字符失败，但「原名入库」模式不受影响。

## 检测与防御

- 检测：上传文件名中带 `<>"'` 等字符，观察列表/详情响应是否原样出现；代码审计关注 `filename` 从 `MultipartFile.getOriginalFilename()` 到前端模板的完整链路。
- 防御：展示文件名时按 HTML 上下文编码（模板默认转义、`textContent`）；服务端只保存并使用随机生成的文件名，展示名与存储名分离且做白名单字符过滤；上传接口同时校验扩展名、MIME 与文件头。
- 加固：CSP 限制内联脚本；附件列表页对文件名做长度与字符集限制（如仅允许字母数字、点、下划线、连字符）。
