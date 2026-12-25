---
id: web-generic-ssrf-ffmpeg-avi-gab2-m3u8-xbin-file-read
title: FFmpeg 转码任意文件读取：AVI 的 GAB2 字幕块内嵌 m3u8，用 /dev/zero 全零密钥与可控 IV 解密出 XBIN 文件头，把本地文件编入转码产物
type: scenario
domain: web
path: web/generic/ssrf
technique: ffmpeg-avi-gab2-m3u8-xbin-file-read
tags:
- ssrf
- file-read
- ffmpeg
- hls
- m3u8
- avi
- xbin
- gab2
- media-parser
- video-converter
- aes-128
- format-confusion
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
affected_versions: FFmpeg 3.2.2、3.2.5、3.1.2、2.6.8 等（原文列举；3.3.2 已修复）
verification:
  verified_by: verifier-V1514
  verified_at: '2026-12-22T07:41:28+08:00'
  notes: 已对照原文核对（5张外链图未下载，不依赖图中独有细节）：AVI 的 GAB2 字幕块内嵌 m3u8 播放列表、avformat_find_stream_info 调 read_gab2sub、判定格式时读首段、/dev/zero 全零 AES-128 密钥+可控 IV 解出 XBIN 文件头、get_input_packet 断点 AVPacket 含 /etc/passwd 开头、av_dump_format 显示 xbin、3.2.2/3.2.5/3.1.2/2.6.8 受影响与 3.3.2 修复、allowed_extensions 补丁及残留、CVE-2016-1897/1898 前身关系均与原文一致；affected_versions 与原文列举一致；dedup_review 与既有泛化 SSRF 卡差异成立；PoC 未本机执行
url: /docs/web/generic/ssrf/web-generic-ssrf-ffmpeg-avi-gab2-m3u8-xbin-file-read/
draft: false
kb_aliases:
- FFmpeg 任意文件读取
- FFmpeg 本地文件泄露
- FFmpeg HLS 文件读取
- FFmpeg GAB2 字幕块
- XBIN 格式混淆文件读取
- /dev/zero 构造 XBIN 头
- ffmpeg-avi-m3u-xbin
- 在线视频转换 任意文件读取
- 视频转码 本地文件泄露
---

## 一句话结论

在线视频转换/转码服务用 FFmpeg 处理用户上传的 AVI 时，攻击者把 HLS（m3u8）播放列表藏在 AVI 的 GAB2 字幕块里：FFmpeg 探测播放列表时按 `#EXT-X-KEY` 从 `/dev/zero` 读 16 字节全零密钥、用攻击者选定的 IV 解密出以 `XBIN` 开头的文件头，把播放列表后续段（如 `file:///etc/passwd`）当成 XBIN 视频流读入，本地文件内容最终被编进转码输出文件，下载转换结果即可读取服务器任意文件。

## 原理

- **入口在 AVI 的 GAB2 字幕块**：AVI 容器可以带 GAB2 格式字幕块；FFmpeg 打开输入文件时 `avformat_find_stream_info()` 会调用 `read_gab2sub()` 读取字幕内容。攻击者把 m3u8 播放列表（以 `#EXTM3U` 开头）放进 GAB2 字幕块，FFmpeg 读取后把它当 HLS 播放列表解析。
- **判定播放列表格式时要读第一个段**：原文对 FFmpeg 3.1.2 的分析指出，FFmpeg 判断播放列表格式时会读取播放列表的第一个 segment，按段 URL 请求内容（对 `file` 协议就是读本地文件/设备），再用读到（并解密）的内容来判断格式。
- **AES-128 全零密钥 + 可控 IV = 想解出什么就解出什么**：HLS 的 `#EXT-X-KEY:METHOD=AES-128,URI=...,IV=0x...` 指定密钥来源与 16 字节 IV，`#EXT-X-BYTERANGE: 16` 限定只读 16 字节密文。PoC 让密钥 URI 与段 URI 都指向 `/dev/zero`：密钥=16 个 0x00，密文=16 个 0x00。AES-128-CBC 下 `明文 = AES_decrypt_K(密文) XOR IV`，K 与密文都已知（全零），攻击者只要反推设置 IV，就能让这一段的明文等于任意 16 字节。原文注释给出解密结果：第一块 `b'XBIN\x1a \x00\x0f\x00\x10\x04\x01\x00\x00\x00\x00'`，第二块 `b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\xbf\n'`——拼起来正是一个 XBIN 文件的文件头（魔数 `XBIN`）。
- **探测结果变成 XBIN，后续段被当 XBIN 流读入**：格式判定看到 `XBIN` 头后，把这路流当 XBIN 视频流处理；播放列表后面指向的段（目标文件，如 `file:///etc/passwd`）作为该 XBIN 流的数据被读入。原文在 `get_input_packet()` 断点处打印 `AVPacket`，其中已出现 `/etc/passwd` 开头部分；`av_dump_format` 打印 `Video: xbin, pal8, 256x240, 25 tbr...` 印证格式被识别为 xbin。
- **文件内容如何外带**：转码把流输出成 mpeg2 并封装进 MP4 等产物，打开/播放转码产物就能看到泄露出的文件内容（原文演示：上传后等待处理完成，点击播放即可看到 `/etc/passwd` 内容）。不转码、直接本地播放恶意 AVI 也会触发同样的读取——此时 FFmpeg 由播放器 App 进程调用，读到的是该 App 有权限读的私有文件（原文举某移动视频 App 的 `data/data/<包名>/shared_prefs/<跟踪 SDK 配置>.xml` 为例）。
- **为什么算绕过**：同类 HLS/concat 协议的 SSRF 与本地文件泄露（CVE-2016-1897/1898）此前已修复：concat 协议进入黑名单，并增加 `protocol_blacklist`/`protocol_whitelist`。本手法不靠 concat 回传，而是在字幕块里重新进入 HLS 解析，并用「格式探测 + 解码器类型混淆（XBIN）」把本地文件带进播放/转码产物，绕过前述限制。
- **修法与残留**：官方补丁（commit 189ff42）给 `HLSContext` 增加 `allowed_extensions` 字段，在 `open_url()` 里对 `file` 协议校验扩展名白名单（除非设为 `ALL`），把 `/etc/passwd` 这类非多媒体扩展名文件挡掉；但原文指出该补丁只是「一定程度上」缓解——白名单内的多媒体扩展名文件依然能被泄露。

## 触发条件

- 目标存在用 FFmpeg 处理用户可控媒体文件的流程（在线视频转换/转码、视频处理服务、调用 FFmpeg 的播放器 App 等），攻击者能提供输入文件；远程场景下转码产物可被上传者取回。
- FFmpeg 为受影响版本：原文列举 3.2.2、3.2.5、3.1.2、2.6.8 等，3.3.2 已修复。
- FFmpeg 会把 AVI 的 GAB2 字幕块内容当媒体解析（`read_gab2sub()` → HLS 探测），且播放列表段 URI 允许 `file` 协议（能读 `/dev/zero` 与目标本地文件）。
- 泄露内容能进入输出：转码产物被返回/可下载（远程场景）；本地场景则是恶意 AVI 被使用 FFmpeg 的 App 打开，读到 App 自身私有文件。

## 利用步骤

1. 准备公开 PoC 生成脚本 `gen_xbin_avi.py`，把要读的目标文件 URL 当参数：`python3 gen_xbin_avi.py file:///etc/passwd sxcurity.avi`，得到在 GAB2 字幕块内嵌 m3u8 播放列表的恶意 AVI。
2. 把恶意 AVI 上传到目标在线视频转换服务（原文演示在某在线视频转换网站上传并等待其排队处理）。
3. 处理完成后下载/播放转码产物（原文为 MP4），查看其中的泄露内容（原文即 `/etc/passwd` 的文本）。
4. 把 `file://` 参数换成其他有权限读取的路径（配置、密钥、源码等）重复读取。
5. 调试/自证：gdb 在 `get_input_packet()` 下断，返回后查看 `AVPacket` 数据已带目标文件开头字节；`av_dump_format` 会显示 `xbin` 视频流。

## PoC

原文给出的生成命令（把目标换成待读文件）：

```bash
python3 gen_xbin_avi.py file:///etc/passwd sxcurity.avi
```

恶意 AVI 的结构与内嵌 playlist 关键片段（原文引用；`### echoing ...` 为 PoC 用注释标注的解密后期望明文）：

```text
AVI 文件头 ... GAB2 字幕块（内含 m3u8）：
#EXT-X-MEDIA-SEQUENCE:0
#EXT-X-KEY: METHOD=AES-128, URI=/dev/zero, IV=0x4c4d465e0b95223279487316ffd9ec3a
#EXTINF:1,
#EXT-X-BYTERANGE: 16
/dev/zero
#EXT-X-KEY: METHOD=NONE
#EXT-X-KEY: METHOD=AES-128, URI=/dev/zero, IV=0x140f0f1011b5223d79597717ffd95330
...
```

说明：密钥与密文都取自 `/dev/zero`（16 字节全零），IV 由作者按「期望明文」反推设定；原文标注两段解密后明文分别是 `b'XBIN\x1a \x00\x0f\x00\x10\x04\x01\x00\x00\x00\x00'` 与 `b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\xbf\n'`，即以 `XBIN` 开头的格式头。完整 AVI 由生成脚本产出，原文未贴出全部字节。

## 变体与关联

- 变体（同一漏洞的另一种绕过，txt 终端法，更简洁）：`GOD.txt` + `/etc/passwd` 两段 m3u8，首段扩展名骗过类型探测成 txt，再以终端文本渲染把文件内容打进输出，见 [[web-generic-ssrf-ffmpeg-hls-txt-segment-terminal-file-read]]。
- 关联 [[web-generic-ssrf-ffmpeg-online-video-converter-avi-m3u8]]：同一「AVI 内嵌 m3u8 → 在线转换器」场景的既有卡片（SSRF/外连视角）；本卡是其格式探测/解码器类型混淆根因与 `/dev/zero` AES 构造 XBIN 头的具体绕过手法。
- 前身漏洞：HLS/concat 协议的 SSRF 与本地文件泄露 CVE-2016-1897/1898（concat 把信息回传）；本手法不用 concat，靠转码/播放产物带出内容。
- 变体（本地 App 播放）：使用 FFmpeg 的本地播放器/App 直接打开恶意 AVI 也会触发，读到的是该 App 私有目录文件。
- 边界：原文指出解析 playlist 时每个 segment 的 URL 协议白名单为 `file,crypto`，把目标换成 `http://` 做 SSRF 行不通；官方扩展名白名单补丁上线后，只有多媒体扩展名文件仍可泄露。

## 检测与防御

- 升级 FFmpeg 到 3.3.2 及以上的修复版本（原文：3.3.2 已修复；注意该补丁只按扩展名白名单限制 `file` 协议，多媒体扩展名文件仍可泄露，如处理敏感环境应进一步限制）。
- 不要直接把用户上传的任意容器文件交给 FFmpeg 自动探测/转码：限制输入格式，用 `-protocol_whitelist` 收窄协议（去掉不需要的 `file` 等），或在无敏感挂载、低权限的沙箱容器内转码。
- 转码产物不直接回传给上传者，或对产物内容做检查后再下发。
- 检测：上传媒体中出现 `#EXTM3U`、`#EXT-X-KEY`、`/dev/zero`、`#EXT-X-BYTERANGE`、`XBIN` 等特征串；FFmpeg 进程打开 `/dev/zero`、`/etc/passwd` 等非媒体路径；日志出现 `xbin` 格式识别（`Video: xbin`）；转码输出里出现文本文件内容。
