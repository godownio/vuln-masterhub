---
id: web-generic-ssrf-ffmpeg-online-video-converter-avi-m3u8
title: 在线视频转换服务的 FFmpeg SSRF：上传内嵌 m3u8/HLS 播放列表的恶意 AVI，让转换器代请求任意 URL 并尝试读本地文件
type: scenario
domain: web
path: web/generic/ssrf
technique: ffmpeg-avi-m3u8-video-converter-ssrf
tags:
- ssrf
- ffmpeg
- hls
- m3u8
- video-converter
- file-read
- avi
- media-parser
cve: []
severity: high
confidence: low
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1367
  verified_at: '2026-12-18T15:58:04+08:00'
  notes: 已对照原文核对：在线视频转换站点、公开 PoC 仓库 ffmpeg-avi-m3u-xbin 与演示视频链接与原文一致；原文未展开 FFmpeg HLS 解析细节，卡片已标 confidence low 且 PoC 段声明无完整 PoC，HLS 机制部分为通用原理补充未逐条验证。
url: /docs/web/generic/ssrf/web-generic-ssrf-ffmpeg-online-video-converter-avi-m3u8/
draft: false
kb_aliases:
- FFmpeg SSRF
- 视频转换器 SSRF
- ffmpeg HLS SSRF
- ffmpeg avi m3u8
- 在线视频转换 本地文件读取
- ffmpeg-avi-m3u-xbin
---

## 一句话结论

在线视频转换服务在服务端用 FFmpeg 自动处理用户上传的媒体文件；攻击者构造一个内嵌 m3u8（HLS）播放列表的恶意 AVI 文件上传后，FFmpeg 会按播放列表里的 URI 去请求远程地址（SSRF）或尝试读取本地文件（`file://`），把转换器变成可访问内网/读取服务器文件的跳板。

## 原理

- FFmpeg 的输入格式不是只看扩展名，而是按文件内容自动探测（probe）。HLS 解封装器（hls/m3u8 demuxer）会解析播放列表 `#EXTM3U`，并对其中列出的分片、`#EXT-X-KEY` 密钥 URI、`#EXT-X-MAP` 初始化段发起请求——这些 URI 可以是 `http(s)://`，也可以是 `file://`/本地路径。
- 攻击者用容器（AVI）包装，让 FFmpeg 在解析该 AVI 时进入 m3u8 解析分支，使播放列表中的 URI 由攻击者控制（公开 PoC 工具 ffmpeg-avi-m3u-xbin 即用于生成这种「AVI + m3u」文件）。
- 请求由转换器所在主机发起，不受浏览器同源限制：URI 指向内网地址即 SSRF；指向 `file:///etc/passwd` 等本地路径时 FFmpeg 会在转换过程中读取该文件（能否外带取决于服务是否回传转换产物或错误详情）。
- 大量在线视频/文件转换网站自动排队执行 FFmpeg 并把结果返回用户，暴露此攻击面（文中点名 onlinevideoconverter、files-conversion 一类站点，并给出演示视频与 PoC 仓库）。

## 触发条件

- 目标提供在线媒体转换/转码，服务端对用户上传的任意文件调用 FFmpeg（不限制输入格式探测）。
- 服务端 FFmpeg 的 HLS 解析器允许按播放列表访问外部 URI（默认协议白名单含 http/https/file/tcp/tls/crypto）。
- 出网可达（SSRF）或转换进程可读目标本地文件（本地文件读取）。
- 若转换结果/错误信息会返回给上传者，可把读取内容外带出来。

## 利用步骤

1. 用 ffmpeg-avi-m3u-xbin 一类工具生成恶意 AVI：内嵌 m3u8 播放列表，其 URI 指向攻击者 canary（验证 SSRF）或 `file:///etc/passwd`（验证本地文件读取）。
2. 上传到目标转换服务并触发转换。
3. 观察 canary 回连确认服务端请求；观察返回的转换产物/错误中是否出现目标文件内容。
4. 把 URI 换成内网地址、云元数据地址或敏感文件路径（配置文件、私钥）。

## PoC

无完整 PoC 代码（原文仅给出公开 PoC 仓库 ffmpeg-avi-m3u-xbin 与演示视频，未贴生成脚本）。HLS 播放列表内容概念示例（需包装进可被 FFmpeg 探测为 HLS 的容器）：

```
#EXTM3U
#EXT-X-TARGETDURATION:10
#EXTINF:10,
file:///etc/passwd
#EXT-X-ENDLIST
```

## 变体与关联

- 变体：URI 指向 `http://169.254.169.254/latest/meta-data/` 读云元数据；指向内网 IP:端口做端口扫描；`#EXT-X-KEY` 的 URI 也可用作出站请求点。
- 变体：FFmpeg 的 concat demuxer、字幕文件、`http://` 输入协议在其他参数可控的场景下也有类似 SSRF 面。
- 关联：HTML 转 PDF 在线转换器的同类 SSRF 场景见 [[web-generic-ssrf-html-to-pdf-online-converter-iframe-file-svg-onload]]。
- 边界：服务端用 `-protocol_whitelist` 限制协议、转换进程在无网络沙箱容器内、转换结果不回传时只能做盲 SSRF。

## 检测与防御

- 用 `-protocol_whitelist` 对 FFmpeg 输入限协议（只留所需协议，禁止 file/http 或仅白名单），并限制输入格式探测。
- 在无网络、无敏感挂载的低权限容器中运行转换进程。
- 检测：FFmpeg 进程发起的非预期外部连接、错误日志中出现 m3u8/HLS 解析与 file:// URI、上传文件中出现 `#EXTM3U` 字样。
