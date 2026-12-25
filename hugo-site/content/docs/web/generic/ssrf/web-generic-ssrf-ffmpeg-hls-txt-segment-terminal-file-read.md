---
id: web-generic-ssrf-ffmpeg-hls-txt-segment-terminal-file-read
title: FFmpeg HLS 播放列表任意文件读取：m3u8 各段拼接后按首个 .txt 段名探测成文本，终端渲染把本地文件内容打进输出
type: scenario
domain: web
path: web/generic/ssrf
technique: ffmpeg-hls-txt-segment-terminal-file-read
tags:
- ssrf
- file-read
- ffmpeg
- hls
- m3u8
- txt
- terminal
- media-parser
- format-confusion
- avi
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1514
  verified_at: '2026-12-22T07:41:32+08:00'
  notes: 已对照原文核对（5张外链图未下载，不依赖图中独有细节）：GOD.txt 首段名决定 txt 类型探测、各段内容拼接为单文件、终端渲染打印 /etc/passwd 三条处理规则与 PoC playlist 与原文一致；段协议白名单 file,crypto 不能 http SSRF、与 XBIN 变体及既有泛化 SSRF 卡的差异说明成立；txt 变体原文未单列版本区间，未设 affected_versions；PoC 未本机执行
url: /docs/web/generic/ssrf/web-generic-ssrf-ffmpeg-hls-txt-segment-terminal-file-read/
draft: false
kb_aliases:
- FFmpeg HLS txt 文件读取
- FFmpeg m3u8 txt 段拼接
- GOD.txt 首段类型探测
- HLS 播放列表 终端打印文件
- txt 段名 类型混淆 文件读取
---

## 一句话结论

在 concat 被拉黑、m3u8 段协议白名单只剩 `file,crypto` 的 FFmpeg 上，攻击者仍可在 AVI 的 GAB2 字幕块里塞一个 m3u8 播放列表：首段写成不存在的 `GOD.txt`（只为让类型探测把内容认成 txt），第二段写 `/etc/passwd`；HLS 解封装把各段内容首尾拼接成一个流，FFmpeg 按首段判定为 txt 文本并按终端的样式渲染，于是把 `/etc/passwd` 的内容打印进转码输出，实现不依赖 HTTP 出站的本地文件读取。

## 原理

原文引用漏洞提交者对 HLS 播放列表处理方式的三点说明：

1. 处理一个 playlist 时，FFmpeg 把所有 segment 的内容连接在一起，当做一个单独的文件来处理；
2. FFmpeg 用 playlist 的第一个 segment 来决定文件的类型；
3. FFmpeg 对 `.txt` 后缀的文件有特殊处理：会尝试把文件内容以终端的方式打印出来。

按这三点逐条对应 poc 的 playlist：

- FFmpeg 在 AVI 的 GAB2 字幕块里看到 `#EXTM3U` 标签，认定文件类型是 HLS playlist；
- `GOD.txt` 这个段文件甚至不需要存在，光是名字就足以让 FFmpeg 把文件类型检测成 txt；
- 各段拼在一起后，因为只有 `/etc/passwd` 真实存在，最后拼出来的内容就是 `/etc/passwd` 的内容；
- 类型为 txt，FFmpeg 按终端绘制并把文件内容打印进输出（转码产物），攻击者从产物里读到文件。

补充说明：

- **为什么不走 SSRF**：原文指出，此时解析 playlist 时每个 segment 的 URL 协议白名单是 `file, crypto`，直接把 `/etc/passwd` 换成 `http://<host>:<port>` 做 SSRF 是行不通的。
- **与 XBIN 变体的关系**：两者都以「AVI GAB2 字幕块内嵌 m3u8」为入口进入 HLS 解析；本卡不用 `#EXT-X-KEY` 和 `/dev/zero` 来伪造格式头，而是利用「段内容拼接 + 首段扩展名决定类型探测 + txt 终端渲染」带出文件，原文评价比 xbin 方法更简洁。
- **前身**：同类的 HLS/concat 协议 SSRF 与本地文件泄露（CVE-2016-1897/1898）被 concat 黑名单与 protocol 白/黑名单修掉后，本条与 XBIN 条属后续绕过。

## 触发条件

- 目标存在用 FFmpeg 处理用户可控媒体文件的流程（上传转码/在线转换等），上传者能取回转码产物。
- 受影响的 FFmpeg：原文主漏洞列举 3.2.2、3.2.5、3.1.2、2.6.8 等，3.3.2 已修复；本 txt 变体是针对前一补丁的 bypass，原文未单独列出其版本区间。
- FFmpeg 会把 AVI GAB2 字幕块里的 `#EXTM3U` 当 HLS 播放列表处理。
- 播放列表段的 URL 协议白名单包含 `file`（原文：`file, crypto`）。
- txt 类型会被渲染/输出到转码产物中。

## 利用步骤

1. 构造 m3u8 播放列表（见 PoC）：首段 `GOD.txt`，第二段目标文件 `/etc/passwd`。
2. 按 AVI GAB2 字幕块内嵌 m3u8 的入口（同 XBIN 手法的封装方式）把它放进 AVI 的字幕块；原文只给出该 PoC 生成的 playlist 内容。
3. 上传/投递给调用 FFmpeg 的目标，触发解析/转码。
4. 在转码产物中读取被终端渲染输出的本地文件内容。
5. 换目标文件路径读取其他文件。

## PoC

原文给出的 PoC playlist 内容：

```text
#EXTM3U
#EXT-X-MEDIA-SEQUENCE:0
#EXTINF:1.0
GOD.txt
#EXTINF:1.0
/etc/passwd
#EXT-X-ENDLIST
```

说明：`GOD.txt` 无需存在，仅用于把类型探测引到 txt；真正存在并被拼接的是 `/etc/passwd`。原文仅贴出 playlist 片段，未贴完整 AVI 生成脚本（按 GAB2 字幕块方式封装即可）。

## 变体与关联

- 关联 [[web-generic-ssrf-ffmpeg-avi-gab2-m3u8-xbin-file-read]]：同一「AVI GAB2 字幕块内嵌 m3u8」入口，用 `/dev/zero` 全零 AES-128 密钥 + 可控 IV 构造 XBIN 头再走 XBIN 解码器；本卡是更简洁的 txt 类型探测变体，不用 AES KEY。
- 关联 [[web-generic-ssrf-ffmpeg-online-video-converter-avi-m3u8]]：「AVI 内嵌 m3u8 → 在线转换器」场景的既有泛化卡（SSRF/外连视角）。
- 前身：CVE-2016-1897/1898 的 concat 回传 SSRF/文件泄露被 concat 黑名单 + protocol 白/黑名单堵住后，本条与 XBIN 条是后续绕过。
- 边界：段协议白名单仅 `file,crypto`，把段换成 `http://` URL 做 SSRF 行不通；官方对 `file` 协议扩展名的白名单补丁（`allowed_extensions`）上线后，非多媒体扩展名（如 `/etc/passwd`）会被拦截。

## 检测与防御

- 升级 FFmpeg（3.3.2 及以上的含 `allowed_extensions` 扩展名白名单补丁的版本；原文指出该补丁一定程度上缓解但多媒体扩展名文件仍能泄露）。
- 限制输入格式与协议（`-protocol_whitelist`），不接受用户任意容器触发 HLS 解析；在低权限、无敏感挂载的沙箱内转码；转码产物内容检查后才回传。
- 检测：上传媒体中出现 `#EXTM3U`、`EXTINF`、`GOD.txt`、本地绝对路径（`/etc/passwd` 等）；FFmpeg 进程读取非媒体文件；FFmpeg 日志/输出出现文本（txt/终端）类格式识别或明显的终端文本渲染视频。
