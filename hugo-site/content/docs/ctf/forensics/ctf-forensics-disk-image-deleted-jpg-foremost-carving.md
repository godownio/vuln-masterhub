---
id: ctf-forensics-disk-image-deleted-jpg-foremost-carving
title: 磁盘镜像已删除图片恢复（file carving）：binwalk 看内嵌 JPG 签名，foremost 批量提取被删图片并逐张查看取 flag
type: scenario
domain: ctf
path: ctf/forensics
technique: disk-image-deleted-jpg-binwalk-foremost-carving
tags:
- ctf
- forensics
- disk-image
- file-carving
- foremost
- binwalk
- jpeg
- deleted-file
- file-signature
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1406
  verified_at: '2026-12-20T05:28:18+08:00'
  notes: 已对照原文与截图04/05核对：题面 hint『Some files have been deleted from the disk image, but are they really gone?』、binwalk 看镜像中有很多 jpg、foremost 输出 Processing 与进度 |*|、图04 的 output/audit.txt 与 output/jpg/00000077.jpg…00005861.jpg 列表、图05 最后一张为红底黄字 flag 图均一致；卡内 binwalk 输出与输出目录路径为 foremost/binwalk 常规行为说明（原文未贴 binwalk 输出）。未设 affected_versions。
url: /docs/ctf/forensics/ctf-forensics-disk-image-deleted-jpg-foremost-carving/
draft: false
kb_aliases:
- 磁盘镜像 已删除 图片 恢复
- foremost 恢复删除文件
- binwalk 看内嵌 jpg 签名
- dd 镜像 file carving
- 文件雕刻 恢复图片
- foremost 文件雕刻
- binwalk jpg 签名
- file carving
---

## 一句话结论

给一个磁盘镜像（`.dd`/`.img`）且提示“有文件被删除了”时，删除通常只清掉了目录项：`binwalk` 就能看到镜像里嵌着一堆 JPG 签名，`foremost disk.dd` 按文件头/尾把可恢复的图片批量 carve 到 `output/jpg/`，逐张查看提取结果（题解里是最后一张 00005861.jpg 红底黄字图）即得 flag——被删文件的数据块还在原地。

## 原理

- 删除文件时文件系统大多只回收目录项/inode 与位图标记，数据块的原始字节并未被擦除，在被覆盖前都还留在镜像里。
- 文件雕刻（file carving）不依赖文件系统元数据：按格式的魔数/结束标记（JPEG 以 `FF D8 FF E0`、`FF D8 FF E1` 等开头，`FF D9` 结束）在原始字节流中找候选起点与终点，把连续段切出来写成独立文件。即使目录结构已丢失也能恢复。
- `binwalk disk.dd` 扫描镜像里嵌入的文件签名与偏移，先确认“里面有一堆 JPG”；`foremost` 用内置类型定义（foremost.conf，默认含 jpg/png/gif/pdf/zip 等常见类型）做批量提取，默认写到 `output/`，并生成 `output/audit.txt` 记录偏移/大小等。
- 原文过程：`foremost disk.dd` 输出 `Processing: disk.dd` 与进度 `|*|`；`output/jpg/` 下得到 `00000077.jpg`、`00001313.jpg` … `00005861.jpg` 等一串图片，最后一张（00005861.jpg）是红底黄字 flag 图（图 4 文件管理器、图 5）。题干提示“有文件被删除了，但它们真的没了吗”即指向“删除 ≠ 销毁”。

## 触发条件

- 题目给 `.dd`/`.img`/`disk.img` 原始磁盘镜像，题干或提示说明“有文件被删除 / 被删的文件真的没了吗”。
- `binwalk image.dd` 输出大量 JPEG 等文件签名；镜像的文件系统可能坏了、挂不上，或挂上后目录里看不到目标文件。
- 需要逐张查看提取出的图片（或按大小/偏移排序）。

## 利用步骤

1. `binwalk disk.dd`：看内嵌文件签名（大量 JPG）；也可用 `binwalk -e` 尝试一键提取。
2. `foremost -i disk.dd -o output`（或直接 `foremost disk.dd`，输出目录默认 `output/`；`-t jpg` 只抽 jpg）：按文件头/尾 carve，得到 `output/jpg/00000077.jpg` … `00005861.jpg` 及 `output/audit.txt`。
3. 逐张打开提取出的图片（`eog output/jpg/*.jpg` 翻页 / 文件管理器缩略图）；题解里看最后一张（00005861.jpg）即是 flag 图。
4. 抄下 flag 提交。

## PoC

```bash
# 侦察：镜像里的内嵌文件签名（应看到一堆 JPEG 段）
binwalk disk.dd

# 文件雕刻：foremost 批量提取 jpg（默认输出到 output/，audit.txt 为清单）
foremost -i disk.dd -o output
ls output/jpg/           # 00000077.jpg 00001313.jpg ... 00005861.jpg
cat output/audit.txt

# 逐张查看，flag 在最后一张图片里
eog output/jpg/*.jpg
```

## 变体与关联

- 同类的镜像恢复场景：FAT16 删除文件非连续簇拼接（`ctf-forensics-fat16-deleted-noncontiguous-extent-recovery`）、Thumbs.db 缩略图缓存恢复已删图片（`ctf-forensics-thumbs-db-deleted-image-thumbnail-recovery`）、ext4 未分配块 strings 残留（`ctf-forensics-ext4-image-unallocated-strings-residual`）、Volatility mftparser 从内存恢复删除文件（`ctf-forensics-volatility-mftparser-deleted-file-recover`）。
- 其他工具：`foremost` 的改进分支 `scalpel`；`binwalk -e` 自动提取；`photorec`/`testdisk` 可按文件系统与签名恢复；`extundelete`（ext 系）等。
- foremost 也常用于从单张图片/内存 dump 中分离尾部追加的 zip/docx 等（`ctf-forensics-foremost-zip-outguess-mp3stego-key-chain`、`ctf-forensics-pcap-http-zip-mask-brute-appended-docx-hidden-text`、`ctf-forensics-volatility-windows-plugin-explorer-memdump-foremost`）。
- 若镜像文件系统本身能挂载，先挂载看目录，再用 `debugfs`/`extundelete` 等按 inode 恢复。

## 检测与防御

- 检测：取证/应急时把可疑或遗失介质做成镜像并记录哈希，跑 `binwalk`、`foremost`/`photorec`、`strings` 评估可恢复的残留数据；若本不该留存敏感数据则说明删除流程无效。
- 防御：敏感介质退役或外借前要安全擦除（覆写）或加密后销毁密钥，而不是仅删除；敏感数据全盘加密；镜像导出走审批与加密通道。
