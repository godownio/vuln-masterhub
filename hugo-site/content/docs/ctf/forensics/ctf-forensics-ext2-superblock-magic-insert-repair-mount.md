---
id: ctf-forensics-ext2-superblock-magic-insert-repair-mount
title: ext2 镜像损坏修复：file 认作 data、debugfs 报 Bad magic number in super-block 时，在超级块偏移 56 插入小端 0xEF53（53 EF）后识别为 ext2，挂载或 debugfs 取出文件
type: scenario
domain: ctf
path: ctf/forensics
technique: ext2-superblock-magic-0xef53-insert-repair
tags:
- ctf
- forensics
- ext2
- ext4
- superblock
- magic-number
- '0xef53'
- debugfs
- disk-image
- mount
- endianness
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1406
  verified_at: '2026-12-20T05:28:15+08:00'
  notes: '已对照原文与截图04/05/11核对：file 对镜像显示 data、debugfs 先报 Checksum errors in superblock! Retrying... 再报 Bad magic number in super-block while opening filesystem；按 ext2 文档在 superblock 第 56/57 字节之间插入 0xef53（小端 53 EF，全文件偏移 1024+56=1080=0x438）；修复后 file 显示 Linux rev 1.0 ext2 filesystem data、UUID=... (large files)，挂载后 flag.jpg 即 Your flag is: ...（图11）均一致。校验时已把标题『debugfs/file 报 Bad magic number』改为『file 认作 data、debugfs 报 Bad magic number』并同步 staging 草稿与 cards.json。原文用 tmpfs/挂载与 debugfs 取文件为 hint 指示，卡已注明；未设 affected_versions。'
url: /docs/ctf/forensics/ctf-forensics-ext2-superblock-magic-insert-repair-mount/
draft: false
kb_aliases:
- ext2 superblock magic 修复
- Bad magic number in super-block
- s_magic 0xEF53
- 超级块 魔数 插入 53 EF
- ext 镜像 损坏 修复 挂载
- debugfs Bad magic number
- Checksum errors in superblock
- 文件系统镜像 魔数 修复
---

## 一句话结论

给一个 `file` 只显示 `data` 的 ext2 镜像、`debugfs` 报 `Bad magic number in super-block` 时，根因通常是超级块里的 `s_magic` 字段（0xEF53）缺失/被改：按 ext2 文档在超级块偏移 0x38（第 56 字节；超级块位于文件偏移 1024，即全文件偏移 0x438/1080）按小端插入 `53 EF`，`file` 立刻变成 `Linux rev 1.0 ext2 filesystem data …`，之后 `mount -o loop` 或 `debugfs` 就能把镜像里的 `flag.jpg` 等文件取出来。

## 原理

- `file` 与 `debugfs`/`fsck` 都是先读超级块再判断文件系统类型/能否打开。ext2/ext4 超级块的 `s_magic` 字段（值 0xEF53）就是它们的“身份证”：超级块固定在文件系统起始偏移 1024（0x400）字节处，`s_magic` 在超级块内的偏移是 0x38（56），占 2 字节。
- 为什么坏：原文 `file fs.img` → `data`（连 ext 都不认）；`debugfs fs.img` → 先 `Checksum errors in superblock! Retrying...` 再 `Bad magic number in super-block while opening filesystem`。`debugfs` 读超级块发现 magic 不对就拒绝打开，必须先把这 2 字节补回去。
- 怎么修：原文按 ext2 文档“在 superblock 的第 56 和 57 字节之间插入 magic number，即 0xef53”。原文特别提示注意端序（hint：Be careful with endianness when making edits）——ext2 是小端字节序，写入的是 `53 EF` 两个字节而不是 `EF 53`；配合超级块起点 1024，插入/写入位置就是全文件偏移 1024+56=1080（0x438）。原文的操作是“插入”这 2 个字节。
- 修复后的验证：`file fixed.img` → `Linux rev 1.0 ext2 filesystem data, UUID=… (large files)`。说明文件系统结构与数据块都在，坏的只是超级块 magic 这一个字段。
- 取文件：镜像里有一批 jpg，其中 `flag.jpg` 打开即是 “Your flag is: …” 的文本（图 11）。`sudo mount -o loop fixed.img /mnt` 后翻目录即可；也可按 hint 用 `/sbin/debugfs fixed.img` 的 `ls` / `dump flag.jpg flag.jpg` 直接导出，无需挂载。

## 触发条件

- 题目给 `.img`/`.dd` 磁盘/文件系统镜像，提示 “corrupted filesystem”“ext2”“superblock”“endianness”，或让你跑 fsck 看它报什么。
- `file fs.img` 显示 `data` 或无法识别；`debugfs`/`fsck.ext2`/`e2fsck` 报 `Bad magic number in super-block`、`Checksum errors in superblock` 等超级块错误。
- 十六进制查看镜像偏移 1024 附近找不到 `53 EF`；镜像其余数据完好。

## 利用步骤

1. 确认损坏点：`file fs.img`（`data`）；`debugfs fs.img` 观察报错（`Bad magic number in super-block`）。
2. 按 ext2 文档定位 `s_magic`：超级块 = 文件偏移 1024 起；`s_magic` 在超级块内偏移 0x38（56），2 字节小端 0xEF53 → `53 EF`。全文件偏移 1024+56 = 1080 = 0x438。
3. 用十六进制编辑器/脚本在偏移 0x438 插入（原文做法）2 字节 `53 EF`，另存为 fixed.img（保留原镜像只读）。
4. 复检：`file fixed.img` 应显示 `Linux rev 1.0 ext2 filesystem data, UUID=… (large files)`。
5. 打开：`sudo mount -o loop,ro fixed.img /mnt` 后 `ls /mnt` 查看（其中有 flag.jpg）；或不挂载，用 `debugfs fixed.img` → `ls` → `dump flag.jpg flag.jpg` 把文件导出。
6. 从 flag.jpg（或相应目标文件）读出 flag。

## PoC

```python
# 在超级块偏移 56 处按小端插入 0xEF53 —— ext2 超级块位于文件偏移 1024，故写入点 = 1024+56 = 1080 (0x438)
b = open("fs.img", "rb").read()
assert b[1080:1082] != b"\x53\xef"          # 原镜像此处不是 s_magic（缺失，需插入而非覆盖）
open("fixed.img", "wb").write(b[:1080] + b"\x53\xef" + b[1080:])
```

```bash
file fixed.img
# Linux rev 1.0 ext2 filesystem data, UUID=... (large files)
sudo mount -o loop,ro fixed.img /mnt && ls -la /mnt   # 其中可见 flag.jpg
# 备选（免挂载，hint 指出 /sbin/debugfs）：
debugfs fixed.img
#   debugfs: ls
#   debugfs: dump flag.jpg flag.jpg
```

## 变体与关联

- ext3/ext4 的 `s_magic` 也是 0xEF53（超级块同样在 1024 起，但 ext4 还要看 s_feature_incompat 等特性字段，如 extents 0x40、64bit 0x80）；magic 补回后可用 `dumpe2fs`/`file` 再确认特性是否一致。
- 超级块损坏的“正规”修法：`e2fsck -b <备份超级块所在块号>`（ext2 在若干块组 1、3、5… 有备份超级块，常见如 8193；可用 `dumpe2fs`/`mke2fs -n` 查位置）。
- 其他文件系统魔数：FAT 引导扇区末尾偏移 510 的 `55 AA`、NTFS 的 `EB 52 90` + `NTFS    `、exFAT 的 `EXFAT   `、XFS 的 `XFSB`；修损坏镜像同理：查格式文档 → 定位字段偏移 → 注意大小端。
- 关联：ext 系镜像取证另见 `ctf-forensics-ext4-image-unallocated-strings-residual`（未分配块 strings 残留）、`ctf-forensics-wsl-ext4-vhdx-offline-inspect`（WSL ext4.vhdx 离线取证）、`ctf-forensics-multi-image-virtual-raid-veracrypt-key`（多块镜像拼回 ext4）。

## 检测与防御

- 检测：对镜像做完整性哈希与 `e2fsck -n`；`file` 认作 `data`、`debugfs` 报 `Bad magic number in super-block`/`Checksum errors in superblock` 即表明超级块被改或损坏。
- 防御/取证规范：证据镜像先做哈希并以只读副本操作；修复前先尝试备份超级块（`e2fsck -b`）并记录所有改动；生产系统保留文件系统校验与快照，敏感磁盘退役前安全擦除并全盘加密。
