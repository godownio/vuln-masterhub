---
id: web-generic-ssrf-resumable-range-download-302-follow-stored-file-echo
title: URL 拉取式上传 + 断点续传 Range 下载器跟随 302：跳转响应体被当作文件分片持久化，下载产物即回显 SSRF
type: scenario
domain: web
path: web/generic/ssrf
technique: resumable-range-download-redirect-stored-file-ssrf
tags:
- web
- ssrf
- redirect
- range
- resumable-download
- file-upload
- cloud-metadata
- non-blind
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1235
  verified_at: '2026-12-14T08:27:57+08:00'
  notes: 已对照原文与全部5张图片核对；拉取式上传、Range续传、302跟随落盘与下载产物回显链路一致；原报告302跟随已修复与卡内medium置信度相符
url: /docs/web/generic/ssrf/web-generic-ssrf-resumable-range-download-302-follow-stored-file-echo/
draft: false
kb_aliases:
- 断点续传 302 SSRF
- Range 续传重定向 SSRF
- 拉取式上传 SSRF 回显
- pull upload SSRF
- 视频链接拉取 SSRF
---

## 一句话结论

平台提供"从 URL 拉取文件/视频"的上传方式、后端用断点续传（Range/Content-Range）分段下载时，攻击者服务器只需在某个续传分段请求上返回 302 指向内网或云元数据地址，后端会跟随跳转并把跳转目标的响应体当作剩余文件内容持久化；攻击者再经平台的下载/预览功能取回该文件，就得到完整响应回显，形成可读内网的有回显 SSRF。

## 原理

- **拉取式上传是 SSRF sink**：服务端代替客户端从用户提供的 link 下载媒体文件，请求由后端发起，天然可访问内网、回环与云元数据；通常平台只做域名/协议白名单校验。
- **断点续传产生多次请求**：对大文件客户端先发 `Range: bytes=0-N`，服务器回 `206 Partial Content` 与 `Content-Range: bytes a-b/总长`，客户端据总长判断未取完，再用新的 Range 继续请求剩余部分。一次上传因此变成对同一 URL 的多次请求。
- **重定向发生在续传阶段**：若下载器复用了默认跟随重定向的 HTTP 客户端，且续传逻辑没有单独禁止跳转，则续传请求收到 302 后，客户端会向 `Location` 发起新请求，并把该响应体当成分段数据写入存储文件——即把内网响应"拼"进正常产物里。
- **回显通道是平台自身功能**：存储文件（视频、附件）本身可被上传者下载或预览，攻击者无需带外通道就能读回内网响应；有的平台下载原始文件需要付费会员，但不影响链路成立。
- **为什么跳转响应会被存下**：续传代码按"剩余字节数"读取响应体写入文件，通常不校验状态码与 Content-Type，302 的空响应体或跳转后的 200 响应体都会进入写入路径。

## 触发条件

- 平台支持用户可控 URL 的拉取式上传/导入（link、远程文件、云盘导入等）。
- 后端对该 URL 采用断点续传方式下载大文件（存在多次 Range 请求）。
- 续传阶段的 302 会被跟随，且跳转后的响应体被写入存储文件。
- 攻击者能通过下载/预览取回存储文件（原始文件下载、附件下载、转换产物等）。
- 后端在云环境时，跳转目标可指向云元数据（如 GCP 的 `metadata.google.internal` 服务账号 token 接口）。

## 利用步骤

1. 抓取拉取式上传请求，确认 link 字段可控、由服务端代取，并观察后端是否带 `Range` 分段请求。
2. 搭建攻击者 HTTP 服务：首个 Range 请求返回 `206` + 一个很大的 `Content-Range` 总长（诱发续传）；后续某次分段请求返回 `302`，`Location` 指向内网服务或云元数据 token 接口。
3. 触发上传，检查服务端日志：后端 UA 带 Range 请求；302 之后紧跟对 `Location` 的请求。
4. 待上传任务完成，通过平台的原始文件下载/预览取回产物，读取拼接进去的跳转目标响应（如 `{"access_token":"..."}`）。
5. 若取到云元数据临时凭据，用其调用云 API 横向。

## PoC

攻击者服务器的状态机（首次声明大文件诱发续传，续传请求返回 302）：

```python
from http.server import BaseHTTPRequestHandler, HTTPServer

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get("Range", "").startswith("bytes=0-"):
            self.send_response(206)                       # 声明总长，触发续传
            self.send_header("Content-Range", "bytes 0-0/20188184")
            self.end_headers()
        else:
            self.send_response(302)                       # 续传分段跳转到内网目标
            self.send_header("Location",
                "http://metadata.google.internal/computeMetadata/v1beta1/"
                "instance/service-accounts/default/token")
            self.end_headers()

HTTPServer(("", 80), H).serve_forever()
```

验证：服务端日志中出现后端带 Range 的多次请求；302 后出现对元数据地址的请求；下载上传产物，尾部/正文含 `access_token` 等内网响应内容。

## 变体与关联

- 首跳白名单 + 302 打内网的通用变体：校验只看第一跳域名/IP 时，跳转目标为私网即可绕过，参见 302 重定向绕过私网校验类卡片。
- 其他"把远程响应写进产物"的回显通道：文件转换器把远程资源嵌入 PDF/文档、CFITSIO EFS 的 http 输入 + outfile 落盘等。
- 302 对非 GET 方法会退化为 GET；307/308 保留方法与请求体，可打到只接受 POST 的内部接口。
- 若下载器禁止跟随跳转、或只把首跳响应落盘，则本链退化为盲 SSRF（仅能探测可达性）。

## 检测与防御

- **修复**：拉取下载使用 `follow_redirects=False` 的客户端，对 `Location` 手动做与首跳相同的校验；续传请求同样禁止跳转。
- **校验**：每次请求（含跳转）解析并校验 scheme 与主机，解析 IP 后拒绝私网、回环、链路本地与云元数据地址；限制跳转次数与跨域跳转。
- **写入前校验**：只接受 `200/206` 且 `Content-Type` 为预期媒体类型的响应体；非分段响应、302 响应体不得写入存储。
- **网络层**：媒体拉取节点出网限制到公网；云上实例限制元数据服务访问（如 GCP 要求 `Metadata-Flavor` 头仍可被部分客户端带上，应配合网络策略）。
- **检测**：同一拉取任务中，Range 请求收到 3xx 后出现对新主机的请求；上传产物中出现 JSON/HTML/元数据内容或与声明类型不符的尾部数据。
