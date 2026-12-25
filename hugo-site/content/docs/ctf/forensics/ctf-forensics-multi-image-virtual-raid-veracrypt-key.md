---
id: ctf-forensics-multi-image-virtual-raid-veracrypt-key
title: 多块等大磁盘镜像按条带重组：R-Studio 虚拟 RAID 拼阵列恢复 ext4，取 key 图与 VeraCrypt 容器
type: scenario
domain: ctf
path: ctf/forensics
technique: multi-image-virtual-raid-veracrypt-key
tags:
- forensics
- disk
- raid
- image
- r-studio
- veracrypt
- ext4
- file-carving
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1092
  verified_at: '2026-12-12T22:04:12+08:00'
  notes: 已对照原文与截图17/19/21/23/24/25/27核对：多块10MB img经R-Studio虚拟RAID恢复ext4，取出key.png与secret后用VeraCrypt挂载读flag；已将PoC成员修正为截图所列5块（suPVGqm6/gSoNiXLC/uGZ85OzT/m8X4exzG/Fsiq6lKn）；条带大小与级别原文未展开，未复跑
url: /docs/ctf/forensics/ctf-forensics-multi-image-virtual-raid-veracrypt-key/
draft: false
kb_aliases:
- RAID0 镜像重组
- 多 img 拼盘
- 虚拟块 RAID
- R-Studio 虚拟 RAID
- key.png 作 VeraCrypt 密钥文件
- 磁盘镜像条带恢复
---

## 一句话结论

当附件是一组大小完全相同的 `.img`（如每块 10MB）且单块无法独立挂载时，应怀疑它们是一块磁盘的条带（RAID0）分段：先用 `file`/010 确认镜像性质并寻找跨块分布的连续文件特征（如某块 0x3C00 处出现 PNG 头、另一块出现 IEND），再用 R-Studio 的虚拟块 RAID 按正确顺序与条带大小把多块镜像拼成阵列，即可识别出 ext4 分区并恢复出 key 图片与 `secret` 容器；最后用 key 图作 VeraCrypt 密钥文件挂载 secret，读取其中的 flag。

## 原理

- **条带切分**：RAID0 把连续数据按固定条带（chunk）轮流写到多块盘上，单独一块只含「每 N 字节取一段」的碎片，因此单块内文件头尾不连续、无法直接挂载；多块按相同条带参数重新交错合并后，文件系统与文件内容才恢复连续。
- **识别依据**：等大镜像、`file` 识别为 raid/未知、010 中 PNG 头（`89 50 4E 47`）出现在非零偏移且另一个镜像在相近位置出现 `IEND`，都是「文件被跨块切开」的直接证据；把多块按候选顺序拼接/交错后能解出完整图片，即验证了条带假设。
- **虚拟 RAID 工具**：R-Studio 的虚拟块 RAID 允许把多个镜像文件当作成员盘，设置 RAID 级别/顺序/条带大小后生成一个虚拟磁盘；软件随后按正常磁盘解析分区表与文件系统（本例识别出 ext4），并可浏览/恢复文件。
- **后续容器**：恢复出的 key 图片与 `secret` 文件放在一起，提示 `secret` 可能是 VeraCrypt 容器；VeraCrypt 支持把任意文件指定为 keyfile，用 key 图的内容参与密钥派生即可挂载，无需口令（或口令与 keyfile 组合）。
- **为什么成立**：条带重组只是还原原始字节序，不修改数据；只要 RAID 级别、成员顺序与条带大小正确，文件系统元数据就重新自洽，恢复出的文件与原始一致。

## 触发条件

- 附件为多块等大磁盘/分区镜像，单块挂载失败或内容碎片化。
- 镜像中存在可识别的跨块文件特征（图片头尾、文件系统 magic 等），可用于验证条带假设。
- 有支持虚拟 RAID 的取证工具（R-Studio、FTK Imager 等）与 VeraCrypt。
- 恢复出的容器/密钥文件完整，可正常挂载。

## 利用步骤

1. `file` 与 010/hexdump 检查每个镜像：确认大小一致、有无分区表/文件系统 magic、是否出现互相衔接的文件片段。
2. 在镜像中搜索文件签名（PNG/JPEG/ZIP 等）与结束标记，判断哪些块属于同一文件，验证「条带切分」假设。
3. 在 R-Studio 中新建虚拟块 RAID，添加全部镜像并设置 RAID 级别、成员顺序、条带大小；逐个组合尝试（如先 3 块组合验证出图片，再补齐其余成员），直到识别出分区。
4. 浏览恢复出的文件系统，恢复 key 图片与 `secret` 文件；确认 `secret` 为加密容器（文件头特征）。
5. VeraCrypt 选择 `secret` 为卷、key 图片为 keyfile 挂载，读取内部 flag。

## PoC

```text
# 识别
file *.img
xxd uGZ85OzT.img | grep -i "PNG"     # 0x3C00 处出现 89 50 4E 47
xxd Fsiq6lKn.img | grep -i "IEND"

# R-Studio：创建虚拟块 RAID，成员 suPVGqm6.img + gSoNiXLC.img + uGZ85OzT.img + m8X4exzG.img + Fsiq6lKn.img
# 识别出 ext4（约 10.5MB），恢复 key.png 与 secret 文件

# VeraCrypt：选择 secret 为卷，勾选 Use keyfiles 指定 key.png 挂载
```

原文未给出条带大小与成员顺序的推导细节，以上为按截图（虚拟 RAID 中列出 suPVGqm6/gSoNiXLC/uGZ85OzT/m8X4exzG/Fsiq6lKn 共 5 个 10MB 镜像、恢复出 ext4 及 key.png/secret）整理的形态，未复跑。

## 变体与关联

- VeraCrypt 卷伪装与 keyfile 挂载的通用手法见 [[ctf-forensics-veracrypt-keyfile-mislabeled-container]]、[[ctf-forensics-veracrypt-hidden-volume-vmdk-7z-winhex]]。
- 其它「镜像不是单盘」的取证：VMDK/EWF 分段、BitLocker 卷恢复见 [[ctf-forensics-bitlocker-vhd-hashcat-rdp-bmc-cache-recovery]]。
- 边界：条带参数（级别/顺序/大小）错误时虚拟盘无法解析；镜像有加密层或坏块时需先修复/解密。

## 检测与防御

- 取证侧：不要对疑似 RAID 成员单独取证，先记录每块哈希与顺序，再在写保护副本上做虚拟重组；保留重组参数以便复现。
- 防御侧：加密容器应与密钥文件分开存放并加口令；RAID 成员盘应做冗余/备份，避免单块损坏导致整体不可读。
