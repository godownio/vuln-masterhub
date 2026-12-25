---
id: code-analysis-reverse-firmware-uimage-manual-repack-crc32-recompute-mkimage-sdram-test
title: 嵌入式固件手工重打包 uImage：cpio+lzma 同字典重压、拼接 64 字节 uImage 头并重算 header/data CRC32（或 mkimage 生成），U-Boot TFTP 仅载入 SDRAM 验证
type: scenario
domain: code-analysis
path: code-analysis/reverse/firmware
technique: uimage-manual-repack-crc32-recompute-sdram-tftp-test
tags:
- firmware
- reverse
- uimage
- uboot
- crc32
- mkimage
- lzma
- cpio
- binwalk
- repack
- tftp
- iot
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-15'
verification:
  verified_by: V1281
  verified_at: '2026-12-15T01:44:14+08:00'
  notes: 已对照原文与全部 22 张图片核对：binwalk 偏移（0x19F70 U-Boot、0x50000 uImage 头、0x50040 内核 LZMA dict 33554432、0x3DA000 文件系统 LZMA dict 1048576）、头字段（header CRC 0x88345E96、data CRC 0x531E94DE、size 3804958、load 0x80000000、entry 0x803B8000）、WinHex 重算值 93D075E9/B72C5C46、mkimage 参数、U-Boot TFTP 选项 1 载入 SDRAM 均与原文一致；原始 flag/CRC 为原文实测值。
url: /docs/code-analysis/reverse/firmware/code-analysis-reverse-firmware-uimage-manual-repack-crc32-recompute-mkimage-sdram-test/
draft: false
kb_aliases:
- uImage 头 CRC 修复
- uImage header CRC
- data CRC 重算
- mkimage 生成 uImage
- binwalk -Me 重打包
- cpio newc + lzma 字典
- U-Boot TFTP 载入 SDRAM
- 固件修改重打包
- 固件刷回
---

## 一句话结论

拿到「U-Boot + uImage 头 + LZMA 内核（内含 cpio 压缩文件系统）」结构的固件，用 `binwalk -Me` 解包改完 rootfs 后要手工重打包：`find . | cpio -H newc -o` 打包、用与原固件相同字典大小的 LZMA 重压（如 `lzma e initrd.cpio initrd.cpio.lzma -d20`），把改好的文件系统拼回内核数据并 `lzma ... -d25` 重压，再在压缩内核前拼接原 64 字节 uImage 头——此时必须重算 uImage 头里的 data CRC32（对头后全部数据）与 header CRC32（先把头 CRC 字段置 0 再对 64 字节头计算），或直接用 `mkimage -A MIPS -O linux -T kernel -C lzma -a 0x80000000 -e 0x803B8000 -d kernel.lzma uImage` 自动生成；最后在 U-Boot 串口菜单选 TFTP 选项（加载到 SDRAM 而不写 flash）试跑验证，避免刷错变砖。

## 原理

- **固件结构**：`binwalk` 看出的典型结构是 U-Boot + `uImage header`(64 字节) + LZMA 内核；内核解压后又是一个 LZMA 压缩的 cpio 文件系统加内核结构信息（原文示意的 DCS-93x 固件：uImage 头在 0x50000，header size 64、header CRC 0x88345E96、image size 3804958、load 0x80000000、entry 0x803B8000、data CRC 0x531E94DE、OS Linux、CPU MIPS、type OS Kernel Image、comp lzma；内核 LZMA 在 0x50040（properties 0x5D，dictionary 33554432 字节），文件系统 LZMA 在 0x3DA000（properties 0x5D，dictionary 1048576 字节））。
- **为什么 lzma 要指定字典大小**：内核与文件系统各自的 LZMA 压缩参数不同（原文内核 32MB 字典、文件系统 1MB 字典），重压时用 `-d20`（1MB）/`-d25`（32MB）保持与原固件一致的字典，否则内核解压器可能解不出或固件结构对不上。
- **uImage 头的 CRC 校验**：64 字节头里含 header CRC 与 data CRC 两个校验字段。data CRC（ih_dcrc）是**头之后全部镜像数据**的 CRC32；header CRC（ih_hcrc）是**把 ih_hcrc 字段清零后的整个 64 字节头**的 CRC32。改过内核/文件系统后必须重算这两个值（原文 WinHex：选中 uImage 头之后的部分 Tools→Compute Hash→CRC32 得 0x93D075E9 填 data CRC，写入新 image 大小；再把原 header CRC 用 00 覆盖后对 64 字节头算 CRC32 得 0xB72C5C46 填回），否则 U-Boot 校验失败直接不启动。
- **mkimage 自动生成**：等价于手工：`mkimage -A MIPS -O linux -T kernel -C lzma -a <load> -e <entry> -n "Linux Kernel Image" -d kernel.lzma uImage` 会按参数生成带正确 CRC 的 uImage 头。
- **U-Boot TFTP 载入 SDRAM 验证**：串口 U-Boot 菜单有「1: Load system code to SDRAM via TFTP」与「2: Load system code then write to Flash via TFTP」；选 1 只把固件载入内存试跑，不写 flash，固件有问题最多当次起不来，不会变砖；确认能启动后再走刷入流程（OpenWrt 固件即在此验证后刷入设备）。
- **升级/改包的本质**：篡改过的 rootfs（加文件、改 rcS 启动脚本）若能重打包并绕过（或满足）头部 CRC 校验，就能以「官方固件」形式被设备接受并启动，形成持久化后门。

## 触发条件

- 目标固件为标准/魔改 uImage 容器（binwalk 能识别 64 字节 uImage header + LZMA 内核），解包后能改 rootfs（如 cpio 段）且需要重打包刷回。
- 设备的引导链（U-Boot）按 uImage 头 CRC 校验启动；能通过串口 U-Boot 菜单 + TFTP 载入固件。
- 改包者能取得原固件头（64 字节）与 lzma SDK（或系统 lzma 工具支持相同参数）与 u-boot-tools（mkimage）。
- 若要 Web 界面升级刷入，还要在 uImage 前拼回固件头部的 U-Boot 段（原文未展开）。

## 利用步骤

1. `binwalk -Me xxx.bin` 解包，确认结构（U-Boot 版本串、uImage header 偏移/参数、内核与文件系统 LZMA 的 offset 与 dictionary size）。
2. 进文件系统目录修改（加文件 / 改 rcS 启动脚本等），用 `find . | cpio -H newc -o > ../initrd.cpio` 重打包。
3. 用与原固件一致的字典大小重压文件系统：`./lzma e initrd.cpio initrd.cpio.lzma -d20`（对应 1MB 字典）。
4. 截取内核数据（uImage 头之后、文件系统 LZMA 之前，原文 `dd if=50040 of=kernelHead bs=1 count=4038656`），`cat initrd.cpio.lzma >> kernel` 拼上新的文件系统，再 `./lzma e ./kernel ./kernel.lzma -d25` 重压内核。
5. 拼 uImage：`dd if=<固件> of=uImageHeader bs=1 count=64`，`cat kernel.lzma >> uImage`；按上法重算 data CRC 与 header CRC（字段用 00 覆盖后算）并写入头（含新的 image size）；或直接 `mkimage ... -d kernel.lzma uImage`。
6. 串口 U-Boot 菜单选 1（Load system code to SDRAM via TFTP，勿选 2 直接写 flash），填设备 IP/服务器 IP/内核文件名，TFTP 下载后自动启动验证；成功后再刷入设备。

## PoC

解包与重打包命令（原文）：

```bash
binwalk -Me dcs932l_v1.14.04.bin
# 修改文件系统后：
cd _...extracted/<rootfs>
find . | cpio -H newc -o > ../initrd.cpio
./lzma e initrd.cpio initrd.cpio.lzma -d20          # 与原固件一致的字典大小

dd if=50040 of=kernelHead bs=1 count=4038656
cp ./kernelHead ./kernel
cat initrd.cpio.lzma >> kernel
./lzma e ./kernel ./kernel.lzma -d25

dd if=dcs of=uImageHeader bs=1 count=64
cp uImageHeader uImage
cat kernel.lzma >> uImage
```

uImage 头 CRC32 修复（WinHex，原文实测值）：

```text
data CRC32  = 对 uImage 头之后全部数据算 CRC32         → 0x93D075E9（填入 ih_dcrc，并填新的 image 大小）
header CRC32 = 先把 ih_hcrc 字段用 00 覆盖，再对 64 字节头算 CRC32 → 0xB72C5C46（填入 ih_hcrc）
```

或用 mkimage 自动生成头（原文）：

```bash
sudo apt-get install u-boot-tools
mkimage -A MIPS -O linux -T kernel -C lzma -a 0x80000000 -e 0x803B8000 \
        -n "Linux Kernel Image" -d kernel.lzma uImage
```

U-Boot TFTP 仅载入 SDRAM 验证（串口菜单选 1，不写 flash）：

```text
Please choose the operation:
   1: Load system code to SDRAM via TFTP.
   2: Load system code then write to Flash via TFTP.
   3: Boot system code via Flash (default).
   ...
1: System Load Linux to SDRAM via TFTP.
 Input device IP (192.168.1.1) ==:192.168.0.100
 Input server IP (192.168.1.100) ==:192.168.0.103
 Input Linux Kernel filename () ==:uImage
```

## 变体与关联

- 关联：[[code-analysis-reverse-firmware-tvt-custom-xz-header-qiling-repack]]（TVT 魔改 XZ 头解包/重打包 + patch mksquashfs，同属固件重打包）、[[code-analysis-reverse-firmware-shrs-container-aes-cbc-sha512-repack]]（SHRS 容器 AES+SHA512 重打包）、[[code-analysis-reverse-firmware-audiocodes-checksum-firmware-patch]]（改 rootfs 后重算 section 校验和刷入）、[[code-analysis-reverse-firmware-openwrt-squashfs-jffs2-overlay]]（OpenWrt 固件取证）。
- 变体：用 `mkimage` 免手工修 CRC；内核压缩类型可换 gzip/xz；固件外层若还有 U-Boot 段/TRX 等容器（如 Web 升级用），需再拼回外层头；文件系统为 SquashFS 时改用 mksquashfs 重打包。
- 边界：哈希/签名（非 CRC）校验的固件不能只改 CRC；uImage 头被魔改（自定义 magic/校验）时 mkimage 生成的头不认，需按原头结构补齐字段；不通过 TFTP 验证直接刷 flash 有变砖风险。

## 检测与防御

- 设备/固件侧：对固件做签名（非仅 CRC32）并验签；U-Boot 启用 secure boot/签名校验；限制 U-Boot 串口菜单 TFTP 刷机（量产关闭或加口令）。
- 检测：监控固件镜像中 uImage header 的 CRC 与内容自洽性（CRC 正确但 rootfs 与官方哈希不符=篡改）；检测新增/修改的 rcS、/sbin、/etc 启动脚本与可疑文件；对 U-Boot 串口/TFTP 的异常操作做日志。
- 逆向/研究侧：对疑似篡改固件先 binwalk 看 uImage 头参数是否异常（load/entry/name/time 与官方不同）、CRC 是否被重算过；比对官方固件根文件系统哈希定位改动。
