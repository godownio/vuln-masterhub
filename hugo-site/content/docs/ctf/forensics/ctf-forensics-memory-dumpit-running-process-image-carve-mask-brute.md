---
id: ctf-forensics-memory-dumpit-running-process-image-carve-mask-brute
title: 内存取证：dump 运行中的 DumpIt 进程内存恢复未完成镜像，carve 压缩包后用图片文字掩码爆破口令
type: scenario
domain: ctf
path: ctf/forensics
technique: memory-dumpit-running-process-image-carve-mask-brute
tags:
- ctf
- forensics
- memory
- volatility
- dumpit
- foremost
- mask-brute
- archive
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1255
  verified_at: '2026-12-14T15:14:01+08:00'
  notes: 已对照原文与图10-23核对：Win7SP1x86 镜像中 DumpIt.exe(PID 3380) 运行中，filescan 定位的 raw 文件对象 dump 内容为空，改 memdump -p 3380 后用 foremost carve 出 00262562.zip（unzip 报 unsupported compression method 99，7-Zip 打开），口令图片为扭曲手写文字，ARCHPR 掩码 ?1?xfCQ6?oYBD6Q? 爆破成功；与原文一致。原文未标注组件版本，未设置 affected_versions。
url: /docs/ctf/forensics/ctf-forensics-memory-dumpit-running-process-image-carve-mask-brute/
draft: false
kb_aliases:
- DumpIt 进程内存取证
- 运行中 DumpIt dump
- 未完成 raw 镜像恢复
- 内存镜像 foremost 提取压缩包
- 图片文字掩码爆破
- ARCHPR 掩码爆破
---

## 一句话结论

内存镜像采集时若 DumpIt 仍在运行，它正在写出的 `{hash}.raw` 文件在镜像里尚未落盘完整；改为 dump `DumpIt.exe` 进程自身的内存，再用 `foremost` 等工具 carve，可恢复出正在生成的 raw 镜像及其中的压缩包；压缩包口令来自另一张图片里的扭曲文字，用 ARCHPR/hashcat 按可见字符做掩码爆破即可解开。

## 原理

- **进程内存包含未落盘数据**：DumpIt 采集物理内存时按块读取并写入输出文件；内存镜像在某一时刻被冻结时，输出文件可能只写入了部分内容（文件对象在磁盘上不完整），但 DumpIt 进程缓冲区/堆里仍保有已读取但未写盘或刚写盘的内存页。
- **进程内存 dump 优先于文件 dump**：`filescan` 能看到 `{hash}.raw` 的文件对象，但 `dumpfiles` 取出的内容可能为空/不完整；`memdump -p <DumpIt PID>` 把整个进程地址空间导出，`foremost`/`binwalk` 按文件头（`Rar!`、`PK`、`MZ` 等）从 dump 中 carve 出内嵌文件，可恢复 raw 镜像与压缩包。
- **压缩方法 99**：恢复出的 zip 可能使用 7-Zip 的 Deflate64/LZMA 等非标准压缩方法（`unsupported compression method 99`），系统自带解压或 unzip 打不开，需用 7-Zip/最新版解压器。
- **口令提示在图片**：另一张图片（手写/扭曲文字）写着压缩包口令；字符存在大小写/形近字歧义（1/l/I、y/g、大小写同形），直接 OCR 不可靠，改用掩码爆破：按可见字符确定长度与每一位的候选集，用 ARCHPR/hashcat 枚举。
- **成立条件**：内存镜像包含运行中的 DumpIt 进程；口令提示图片可提取；压缩包口令是图片文字的精确内容（或按题目规则变换）。

## 触发条件

- 已获取 Windows 内存镜像，`pslist` 中存在 `DumpIt.exe`，桌面上有其输出文件。
- `filescan` 找到 `{hash}.raw` 但 `dumpfiles` 内容为空/不完整，说明采集时 DumpIt 仍在运行。
- 镜像中存在加密压缩包与口令提示图片。
- 有 Volatility、foremost/binwalk、7-Zip、ARCHPR/hashcat 等工具。

## 利用步骤

1. `volatility -f mem.raw imageinfo` 确定 profile（如 `Win7SP1x86`）；`pslist` 确认 `DumpIt.exe` 的 PID。
2. `filescan | grep -Ei 'png|jpg|zip|rar|7z|raw'` 找图片、压缩包与 raw 镜像文件对象；`dumpfiles -Q <offset> -D ./` 导出可提取的文件。
3. 若 raw 文件内容为空，`memdump -p <DumpIt PID> -D ./` 导出 DumpIt 进程内存。
4. 对进程内存 dump 跑 `foremost`/`binwalk -e`，按魔数 carve 出 raw 镜像、zip/rar 等文件；用 `file` 确认类型。
5. 若 zip 报 `unsupported compression method 99`，改用 7-Zip/最新 unrar 打开或列出。
6. 提取口令提示图片，识别可见字符与每位候选集（大小写、形近字），用 ARCHPR 掩码模式或 `hashcat -a 3` 爆破 zip/rar 口令。
7. 用爆破出的口令解压，读取 flag/下一阶段文件。

## PoC

```bash
# 1) 内存镜像画像与进程
volatility -f mem.raw imageinfo
volatility -f mem.raw --profile=Win7SP1x86 pslist | grep -i dumpit

# 2) 文件对象定位与导出
volatility -f mem.raw --profile=Win7SP1x86 filescan \
  | grep -Ei 'png|jpg|zip|rar|7z|raw'
volatility -f mem.raw --profile=Win7SP1x86 dumpfiles -Q 0x000000001fca1130 -D ./

# 3) raw 文件不完整时 dump DumpIt 进程内存
volatility -f mem.raw --profile=Win7SP1x86 memdump -p 3380 -D ./

# 4) carve 进程内存中的文件
foremost -i 3380.dmp -o output/
binwalk -e 3380.dmp

# 5) 压缩方法 99 用 7-Zip；口令用掩码爆破
7z l output/zip/00262562.zip
hashcat -a 3 -m 17200 hash.txt '?u?l?d?s' ...   # 或 ARCHPR 掩码模式
```

## 变体与关联

- 变体：采集工具换成 procdump/任务管理器转储，同样优先 dump 正在写盘的进程。
- 变体：口令提示可能是二维码/条形码/手写文字；二维码直接扫，扭曲文字用掩码爆破或 OCR+人工校正。
- 关联：[[ctf-forensics-process-memory-dump-gimp-raw-image]]（进程内存 dump 恢复画面）、[[ctf-forensics-memory-cross-artifact-password-chain]]（内存证据口令链）、[[ctf-forensics-aztec-barcode-password-appended-image-carve-png-ihdr-height-fix]]（图片口令 + 压缩包）。
- 边界：DumpIt 已退出且缓冲区被回收、镜像中无提示图片、口令含不可见随机字符时，本链不成立。

## 检测与防御

- 该卡为 CTF 取证手法；现实中内存镜像会包含大量未落盘敏感数据，取证/攻击价值高。
- 防御：敏感数据不在内存中长期驻留；压缩包口令使用高熵随机值而非图片可读文字；内存采集与转储需授权并加密保存。
- 检测：内存镜像中出现 DumpIt/取证工具进程与其输出文件；压缩包口令为低熵可掩码枚举的字符串。
