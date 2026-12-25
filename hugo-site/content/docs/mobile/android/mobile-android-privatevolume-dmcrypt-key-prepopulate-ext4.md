---
id: mobile-android-privatevolume-dmcrypt-key-prepopulate-ext4
title: Android vold PrivateVolume 密钥预置：把 dm-crypt 密钥放进 /data/misc/vold/expand_{partGuid}.key，再提供 GPT 分区类型 kGptAndroidExpand(193D1EA4-B3CA-11E4-B075-10604B889DCF) 的第二块 USB 存储，vold 解密挂载攻击者自控 ext4，获得任意 DAC 权限与 SELinux 标签的可执行文件
type: scenario
domain: mobile
path: mobile/android
technique: privatevolume-dmcrypt-key-prepopulate-arbitrary-selinux-label
tags:
- android
- vold
- privatevolume
- dm-crypt
- ext4
- selinux
- usb
- physical-access
- tcb
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1425
  verified_at: '2026-12-20T13:21:44+08:00'
  notes: 已对照原文核对：PrivateVolume 需 GPT、kGptAndroidExpand 类型 UUID、/data/misc/vold/expand_{partGuid}.key（小写十六进制）、dm-crypt ext4/f2fs、挂 vfat 到 /data/misc 预置密钥、复合设备双 mass storage 停止第二设备首次读取制造顺序、ext4 可控 DAC 与 SELinux 标签均与原文一致；触发条件中“Android 6+ adoptable storage”为补充背景非原文；PoC 为示意未在本机执行
url: /docs/mobile/android/mobile-android-privatevolume-dmcrypt-key-prepopulate-ext4/
draft: false
kb_aliases:
- vold PrivateVolume 密钥预置
- expand_{partGuid}.key
- kGptAndroidExpand
- Android 挂载攻击者 ext4 任意 SELinux 上下文
- PrivateVolume 滥用
- dm-crypt 密钥文件预置
---

## 一句话结论

Android 的 vold 支持两种 USB 存储：PublicVolume 与 PrivateVolume。PrivateVolume 必须是 GPT 分区、含类型 UUID 为 `kGptAndroidExpand`（193D1EA4-B3CA-11E4-B075-10604B889DCF）的分区，内容是 dm-crypt 加密的 ext4/f2fs，密钥从 `/data/misc/vold/expand_{partGuid}.key`（partGuid 为 GPT 分区 GUID 的小写十六进制）读取。攻击者先用路径穿越把 vfat 挂到 `/data/misc`（写出该密钥文件），再用第二个 USB 存储提供“按自己的 GUID 加密好的 ext4”作为 PrivateVolume——vold 解密挂载后，攻击者可以控制该 ext4 上的 DAC 属主/权限与文件 SELinux 标签（setxattr），等于在 `/data` 上得到任意上下文、可执行（PROT_EXEC）的受控文件。

## 原理

- **PrivateVolume 的密钥查找**：vold 用 GPT `partGuid` 规范化小写十六进制拼路径 `/data/misc/vold/expand_{partGuid}.key`；如果该文件存在，就用里面的密钥解开分区上的 dm-crypt（`kGptAndroidExpand` 类型分区），再挂 ext4/f2fs。
- **预置密钥**：vold 本不会为陌生 U 盘准备密钥，但攻击者已经能用 CVE-2018-9445 的挂载穿越把自控 vfat 挂在 `/data/misc`（或 `/data`）——把自己的密钥文件放进去后，vold 在挂载 PrivateVolume 时会读取到它。
- **排序**：原文在“第一个恶意 USB 大容量存储仍连接”时，用 vold 读到的密钥去解第二个 PrivateVolume。实现上一个复合设备提供两个 mass storage LUN，并在 blkid/扫描要对第二个 LUN 做首次读取时“暂停”（停止第一次读）以制造所需顺序。
- **为什么 PrivateVolume 比 vfat 强**：ext4 上攻击者能任意设置文件属主/权限（DAC）和每个文件的 SELinux 上下文（security.selinux xattr），并允许任意进程访问甚至以 `PROT_EXEC` 映射——解决了 vfat “文件全带 u:object_r:vfat:s0，zygote/system_server 等域不能交互”的限制。
- **本质**：vold 把“用户提供的密钥文件 + 用户提供的 GPT 分区”当可信输入，密钥预置 + 自控文件系统让攻击者能往 `/data` 里塞任意 SELinux 标签的文件，为后续 zygote 注入铺路。

## 触发条件

- 已能用挂载路径穿越把 vfat 挂到 `/data/misc`（或能写 `/data/misc/vold/`）——依赖 CVE-2018-9445 / 变色龙 gadget。
- 设备 vold 支持 PrivateVolume（Android 6+ 的 adoptable storage 机制；原文 Pixel 2 实测）。
- 攻击者可控制 USB gadget 提供 GPT 分区（类型 kGptAndroidExpand）及 dm-crypt 加密的 ext4，并预知分区 GUID 以命名密钥文件。
- SELinux 允许 vold 读取 `/data/misc/vold/expand_*.key` 并挂载该分区（vold 本就是此设计用途）。

## 利用步骤

1. 按 CVE-2018-9445 把 vfat 挂到 `/data/misc`（挂载路径穿越），在其中写入 `vold/expand_{GUID}.key`（自己的 dm-crypt 密钥；GUID 是你 GPT 分区表里该分区的 GUID，小写十六进制）。
2. 同一复合 gadget 的第二 LUN 暴露一个 GPT 磁盘：分区类型 `193D1EA4-B3CA-11E4-B075-10604B889DCF`（kGptAndroidExpand），内容是用上面密钥做的 dm-crypt ext4；启动时暂停该 LUN 的首次读取以维持顺序（先让 vold 读到 /data/misc 里的 key）。
3. vold 将其识别为 PrivateVolume，读 `/data/misc/vold/expand_{GUID}.key` 解密并挂载 ext4。
4. 在 ext4 里放置带目标 SELinux 标签（如 `u:object_r:system_file:s0`、后续 zygote 需要的标签）的文件与目录，设置属主/权限（如 0700 root:root），攻击者可借此控制 `/data` 上的可执行内容。

## PoC

```text
# vold 私钥路径（原文）
/data/misc/vold/expand_{partGuid}.key        # partGuid = GPT 分区 GUID 小写十六进制

# GPT 分区类型（原文）
kGptAndroidExpand = 193D1EA4-B3CA-11E4-B075-10604B889DCF

# 时序（示意）
1) mount vfat -> /data/misc           # 经 CVE-2018-9445 挂载穿越
2) 写 /data/misc/vold/expand_{GUID}.key
3) gadget 第二 LUN: GPT 分区(kGptAndroidExpand) + dm-crypt(ext4)
4) vold 读 key -> 解密 -> 挂载 PrivateVolume (ext4)
5) ext4 内文件可设任意 SELinux 标签 / DAC 权限 / PROT_EXEC
```

说明：原文为 Project Zero OATmeal 研究报告的步骤描述；无现成 PoC 代码发布细节，本卡按原文整理，未在本机复现。

## 变体与关联

- 关联：[[mobile-android-vold-blkid-label-uuid-mount-path-traversal-cve-2018-9445]]（前置：把 vfat 挂到 /data/misc）、[[mobile-android-chameleonic-usb-mass-storage-gadget-differential]]（同一复合 gadget 的双内容/多 LUN 技巧）、[[mobile-android-zygote-boot-oat-dalvik-cache-injection]]（下一步：用这里得到的任意标签文件替换 boot.oat）。
- 边界：不支持 adoptable storage/PrivateVolume 的设备不适用；/data/misc 不可写且无法穿越时无法预置密钥；vold 若校验分区 GUID 与 key 文件一致性以外的东西（如 keystore）则失败。

## 检测与防御

- 检测：`/data/misc/vold/expand_*.key` 出现非系统创建的密钥；挂载了来源为 USB 的 PrivateVolume/ext4；GPT 分区类型 kGptAndroidExpand 的可移动介质。
- 防御：打 CVE-2018-9445 补丁；vold 不信任 USB 来源的分区 key 路径（限制 PrivateVolume 仅对内部存储）；Android 9+ 锁屏不挂载新 USB；对 `/data/misc/vold` 做完整性监控。
