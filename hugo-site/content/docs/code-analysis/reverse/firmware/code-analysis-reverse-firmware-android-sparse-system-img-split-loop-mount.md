---
id: code-analysis-reverse-firmware-android-sparse-system-img-split-loop-mount
title: 车机/Android 固件 sparse system.img 拆包：解析 magic 与分块表取出镜像后 loop 挂载读取文件系统
type: scenario
domain: code-analysis
path: code-analysis/reverse/firmware
technique: android-sparse-system-img-split-loop-mount
tags:
- firmware
- android
- sparse-image
- vehicle
- filesystem
- extraction
- reverse
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1135
  verified_at: '2026-12-13T08:39:15+08:00'
  notes: 已对照原文与全部15张幻灯片核对：img10确认自写Python脚本按offsetSize/imageSize切出system_N.img后sudo mount -o loop并ls到app/bin/etc/framework等目录；已将卡内sparse magic由0x3AFF26ED修正为常量0xED26FF3A(文件开头字节3A FF 26 ED)
url: /docs/code-analysis/reverse/firmware/code-analysis-reverse-firmware-android-sparse-system-img-split-loop-mount/
draft: false
kb_aliases:
- sparse image 拆包
- system.img 解包挂载
- Android sparse 格式
- 车机固件文件系统提取
- mount -o loop system.img
- '0xED26FF3A'
---

## 一句话结论

车机/Android 固件里的 `system.img` 常是 Android sparse 镜像（magic `0xED26FF3A`，文件开头字节为 `3A FF 26 ED`），不能直接挂载；按稀疏头与分块表把数据块取出、还原成 raw ext4 镜像后再 `mount -o loop`，即可读取出 `bin/app/framework/priv-app/vendor` 等完整文件系统，用于找硬编码凭据、调试入口与预置服务。

## 原理

- **Android sparse 镜像格式**：文件头含 magic（`SPARSE_HEADER_MAGIC` = `0xED26FF3A`，小端存放，十六进制查看时文件开头为 `3A FF 26 ED`）、主/次版本、文件头与分块头大小、块大小、总块数与总块数、镜像校验和；其后是一组 chunk，每个 chunk 头声明类型（RAW 原始块 / FILL 填充 / DONT_CARE 空洞 / CRC32）与块数。RAW 块里才是真正的文件系统数据，FILL/DONT_CARE 表示重复填充或空洞。
- **不能直接挂载**：sparse 文件带自定义头与 chunk 结构，`mount` 只认 raw ext4 等文件系统；必须先按 chunk 表把数据拼回 raw 镜像（去掉 sparse 头、展开 FILL/DONT_CARE）。
- **还原后 loop 挂载**：raw `system.img` 是 ext4 文件系统，`mount -o loop` 把它挂到目录即可浏览；Android 系统分区里通常有 `app/`、`priv-app/`、`framework/`、`bin/`、`etc/`、`vendor/`、`lib/` 等目录。
- **为什么要拆**：车机固件更新包多为 zip/OTA 包，内部 `system.img`/`super.img` 是 sparse 或逻辑分区格式；拆开挂载后才能做静态审计（预置 APK、系统属性、SSH/ADB 凭据、调试服务、证书与密钥）。

## 触发条件

- 已拿到车机/Android 固件更新包（zip/OTA/线刷包），其中 `system.img` 等镜像文件为 sparse 格式。
- 本机有 Linux 环境与 root 权限（loop 挂载需要）或可用 `simg2img` 等工具。
- 镜像未加密或已获得解密密钥（Android 7+ 部分分区可能加密/校验）。

## 利用步骤

1. 解压更新包，定位 `system.img`（或 `super.img` 等逻辑分区镜像）；用 `file`/十六进制查看确认是否为 sparse（开头 `3A FF 26 ED`）。
2. 用标准工具还原为 raw 镜像：
   ```bash
   simg2img system.img system_raw.img      # sparse -> raw
   file system_raw.img                     # 期望 ext4 filesystem data
   ```
   原文使用自写脚本：读取 sparse 头，按 magic（`0xED26FF3A`，文件开头字节为 `3A FF 26 ED`）与 imageSize/offsetSize 等分块信息把数据取出为多个 `system_N.img`，再得到可挂载的镜像。
3. loop 挂载读取文件系统：
   ```bash
   sudo mount -o loop,ro system_raw.img /mnt
   ls /mnt        # bin etc app priv-app framework vendor ...
   ```
4. 在挂载目录里做审计：`etc/` 配置与凭据、`bin/` 调试二进制、`app/priv-app/` 预置应用、`build.prop`/属性文件、`lib/` 原生库与证书；必要时配合 `strings`/反编译继续分析。
5. 若镜像是 `super.img`（动态分区），先用 `lpunpack` 拆出各逻辑分区再按上述步骤处理。
6. 测试结束 `umount /mnt` 并清理临时镜像。

## PoC

```bash
# 1) 确认 sparse
xxd -l 4 system.img          # 00000000: 3aff26ed

# 2) 标准工具还原
simg2img system.img system_raw.img
file system_raw.img          # ext4 filesystem data

# 3) loop 挂载
sudo mkdir -p /mnt/system
sudo mount -o loop,ro system_raw.img /mnt/system
ls /mnt/system               # app bin etc framework priv-app vendor ...

# 4) 快速翻查敏感信息
sudo grep -RIl --exclude='*.so' -e 'password' -e 'ssh-rsa' /mnt/system/etc 2>/dev/null | head
```

## 变体与关联

- 变体：`super.img` 动态分区用 `lpunpack` 拆出 `system_a`/`vendor_a` 等后再还原挂载。
- 变体：镜像被加密时先逆向 OTA 解密流程或 from 固件内工具取密钥，再还原。
- 变体：没有 root/loop 权限时用 `ext4fuse`、7-Zip 或 `debugfs` 只读导出文件。
- 关联：固件提取与镜像解密、OTA 包下载地址获取（拿到固件的前置）、预置 APK/系统开发生态分析。
- 边界：sparse 版本/厂商定制变体、加密分区、AVB/dm-verity 校验可能阻止挂载或修改；只读挂载可避免破坏镜像。

## 检测与防御

- 厂商侧：固件包加密或使用受控分发，避免 OTA 包 URL 无鉴权可下载；对系统分区敏感凭据做安全存储而非硬编码。
- 分析侧：确认镜像哈希与来源可信，使用只读挂载；不要在宿主机上执行镜像内二进制。
- 蓝队：监控公开渠道出现的本单位固件包；在固件中避免预置调试账号、固定 SSH 口令与明文密钥。
