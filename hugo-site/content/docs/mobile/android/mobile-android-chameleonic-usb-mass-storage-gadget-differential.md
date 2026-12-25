---
id: mobile-android-chameleonic-usb-mass-storage-gadget-differential
title: 变色龙 USB 大容量存储 gadget：f_mass_storage + FUSE direct_io 后备文件，同一偏移的多次读取返回不同内容（Linux __blkdev_put 关最后一个 fd 即清块设备页缓存），让 blkid 看到长标签文件系统而 fsck/vfat 看到正常 FAT
type: scenario
domain: mobile
path: mobile/android
technique: chameleonic-usb-mass-storage-gadget-differential-read
tags:
- android
- usb
- gadget
- f_mass_storage
- fuse
- direct-io
- physical-access
- block-device
- chameleon
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1425
  verified_at: '2026-12-20T13:21:41+08:00'
  notes: 已对照原文核对：__blkdev_put() 在最后 fd 关闭时清块设备页缓存、blkid 与 fsck_msdos/内核 vfat 重读同一数据、f_mass_storage+FUSE direct_io/FOPEN_DIRECT_IO、configfs 复合 gadget、树莓派 Zero W 均与原文一致；原文未附 gadget 配置脚本，PoC 为示意未在本机执行
url: /docs/mobile/android/mobile-android-chameleonic-usb-mass-storage-gadget-differential/
draft: false
kb_aliases:
- 变色龙 USB 大容量存储
- Chameleonic USB Mass Storage
- USB gadget 同一位置不同内容
- f_mass_storage FUSE direct_io
- 恶意 U 盘 区间对齐 假设备
- __blkdev_put 清块缓存
---

## 一句话结论

物理攻击者用 Linux 设备端 USB（如树莓派 Zero W）的 `f_mass_storage` gadget 加 FUSE 后备文件（`direct_io`，自己的内核也不缓存），让“伪 U 盘”对**同一偏移的多次读取返回不同的数据**：vold 的 blkid 第一次打开读时呈现带长标签的文件系统头（拿到任意长 `LABEL`/伪 UUID），该 fd 关闭后 Linux `__blkdev_put()` 会丢弃块设备页缓存，随后 fsck_msdos 与内核 vfat 再读同一位置时可得到一份完全正常的 FAT 文件系统，从而通过 `vfat::Check` 与内核挂载校验。

## 原理

- **块设备页缓存随最后 fd 关闭而失效**：用户态直接与块设备交互时 Linux 在 page cache 缓存块设备页面，但 `__blkdev_put()` 在引用设备的最后一个 open 文件关闭时会删除与该块设备关联的缓存数据。因此“blkid 读 → 关闭 → fsck/kernel 再读”之间缓存已被清空，设备的每次打开都可以看到不同内容（对攻击者可控的伪造设备而言）。
- **双内容服务**：blkid 通过 magic/启发式识别文件系统类型并读取 LABEL/UUID（对不同类型标签长度上限不同：FAT 11 字节，romfs 等更长）；Android 随后还要对 vfat 做 `vfat::Check`（fsck_msdos）和内核 vfat 挂载。两种视角对文件系统头的校验不同——用同一偏移返回两套内容即可分别满足：第一次给 blkid 看“长标签 FS”，第二次给 fsck/vfat 看合法 FAT。
- **Linux 设备端 USB gadget**：内核自带 USB gadget 实现（mass storage、HID、Ethernet 等），用基于伪文件系统的配置界面（configfs）即可组合成复合小工具；`f_mass_storage` 功能原本用普通文件作后备存储，把后备文件换成一个 FUSE 文件系统上的文件并用 `direct_io`/`FOPEN_DIRECT_IO` 标志，就能在每次 read 请求时按“第几次打开/读到哪”动态返回数据，同时避免本机内核缓存干扰。
- **为什么成立**：漏洞利用需要把长 LABEL 注入到 vold 眼中，但 FAT 11 字节标签放不下 `UUID="../../data`；变色龙设备把“识别用的读”和“校验/挂载用的读”解耦成两次不同回答，等于让攻击者自定义 blkid 看到的世界，是“TOCTOU/双读差异”在 USB 块设备层的实现。

## 触发条件

- 攻击者有一台支持 USB device 模式、可跑 Linux gadget（configfs）的设备（原文树莓派 Zero W）。
- 目标主机在挂载流程中会多次、分开打开同一块设备（vold→blkid 在 blkid_untrusted 域跑完后关闭，再由 fsck_msdos/内核 vfat 重读——Android vold 流程即如此）。
- 内核 gadget 的 f_mass_storage 支持可切换的后备（用 FUSE/direct_io 实现）。
- 目标无防止同一设备内容变化的校验（例如前面步骤不缓存也不比对 blkid 与内核读到的字节）。

## 利用步骤

1. 在树莓派（或其它 USB device 能力的 Linux 板）上配置复合 gadget：一个 mass storage 功能，LUN 后备文件放在 FUSE 文件系统上，打开标志为 `FOPEN_DIRECT_IO`/`direct_io`。
2. FUSE 侧实现状态机：
   - 第 1 次 open/read（blkid 阶段）→ 返回带超长 `LABEL="UUID="../../data"` 或伪造 UUID 的文件系统头（与目标 FS 类型匹配的 magic 以让 blkid 识别，如 romfs）；
   - 检测到上次 fd 已 close（或读取序号变化）→ 后续 open/read（fsck_msdos、内核 vfat）→ 返回一份完全正常的 FAT12/16/32 镜像数据。
3. 把 gadget 插入锁屏 Android 手机；vold 依次：blkid 读（拿到长标签/伪 UUID）→ 关 fd（`__blkdev_put` 清缓存）→ fsck/vfat 读（看到正常 FAT）→ 挂载成功。
4. 配合 vold 路径穿越（CVE-2018-9445）把 vfat 挂到任意目录（如 `/data`、`/data/misc`）。

## PoC

```text
# 概念时序（原文）：
open(blockdev)      # 第1次：blkid 读
  read() -> <长标签文件系统头, LABEL="UUID="../../data ...">
close()             # __blkdev_put() 删除块设备 page cache
open(blockdev)      # 第2次：fsck_msdos / vfat::Mount 读
  read() -> <正常 vfat 文件系统>
mount()             # 成功

# gadget 配置（示意）
#   configfs: usb_gadget/<udc>/functions/mass_storage.0/lun.0/file = /mnt/fuse/backing.img
#   FUSE 服务：FOPEN_DIRECT_IO，按 open 次数/偏移返回两套内容
```

说明：原文未给出 gadget 配置脚本全文，只描述 f_mass_storage + FUSE direct_io 思路；本卡按原文整理，未在本机复现。

## 变体与关联

- 变体：同一“同一偏移多次读不同内容”思路可用于其它“先检测后使用且中间关闭 fd”的目标（如其他系统的 automount 流程）。
- 关联：[[mobile-android-vold-blkid-label-uuid-mount-path-traversal-cve-2018-9445]]（本条服务的漏洞）、[[mobile-android-privatevolume-dmcrypt-key-prepopulate-ext4]]（挂到 /data/misc 预置 PrivateVolume 密钥）。
- 边界：目标在挂载前不重用同一 fd 或把 blkid 读到内容缓存复用时不成立；某些内核/配置不会在 close 后丢缓存（如以裸设备保持打开）时失效。

## 检测与防御

- 检测：设备插入后块设备内容在多次打开间不一致（可在锁屏挂载时抓 USB 流量嗅探/逻辑分析仪比对多次 SCSI READ 同 LBA 返回不同数据）；异常卷标；挂载点越界。
- 防御：同一块设备读结果在挂载流程内保持一致（缓存/哈希校验）；修复 vold UUID 校验（CVE-2018-9445 补丁后注入不再有效）；Android 9+ 锁屏不挂载新 USB；物理接触威胁建模。
