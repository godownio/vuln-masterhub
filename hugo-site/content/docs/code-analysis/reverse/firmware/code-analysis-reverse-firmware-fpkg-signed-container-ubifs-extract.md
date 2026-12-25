---
id: code-analysis-reverse-firmware-fpkg-signed-container-ubifs-extract
title: 固件 FPKG 签名容器解析与 UBIFS 提取：magic fpkg + product_name + firmware_type/version/size + checksum(20B)/signature(128B)，firmware_data 偏移 0x1C 起即 UBIFS，binwalk 定位后 ubireader_extract_files 还原根文件系统
type: scenario
domain: code-analysis
path: code-analysis/reverse/firmware
technique: fpkg-signed-container-ubifs-extract
tags:
- firmware
- reverse
- fpkg
- ubifs
- binwalk
- ubi_reader
- container
- signature
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1506
  verified_at: '2026-12-22T05:07:16+08:00'
  notes: 已对照原文 FPKG 段与 Kaitai 文本输出核对：magic fpkg、product_name_size=4、firmware_type=1、firmware_version=905、firmware_size=21712896、checksum 20B、signature 128B、firmware_data 偏移 0x1C 起 UBIFS、binwalk 输出与 ubireader_extract_files -k 还原目录树均一致；产品代号用占位符，卡内无厂商/产品/型号/FCC ID/CPU 厂商/域名/作者名；6 张外链图未落盘；dedup 全为 new/related；未本地复现。
url: /docs/code-analysis/reverse/firmware/code-analysis-reverse-firmware-fpkg-signed-container-ubifs-extract/
draft: false
kb_aliases:
- FPKG 固件解析
- FPKG 容器格式
- 固件头部 fpkg magic
- UBIFS 镜像提取
- ubireader_extract_files
- binwalk UBIFS 偏移
- 固件容器头 field 布局
---

## 一句话结论

该固件镜像以 `66 70 6b 67`（`fpkg`）magic 开头，头部依次为 `product_name_size`(4)、`product_name`（原文产品代号占位符）、`firmware_type`、`firmware_version`、`firmware_size`、`checksum_type`、`checksum_size`(20)、`signature_type`、`signature_size`(128)，随后是 `firmware_data`、20 字节 `checksum`、128 字节 `signature`；`firmware_data` 在偏移 `0x1C` 处直接是 UBIFS 超级块，`binwalk` 可识别，`ubireader_extract_files -k` 即可还原完整嵌入式 Linux 根文件系统（含 `/etc/shadow`、init 脚本、守护进程）。包已签名、不能刷自造固件，但不影响离线解析与提取。

## 原理

- 厂商固件常见结构：定长头部（magic + 元数据 + 长度字段） + 原始文件系统镜像 + 校验和 + 签名。识别 magic 并按字段宽度顺序解析即可定位内嵌文件系统的起止。
- 原文反汇编固件更新/加载相关共享库（`libfpkg.so`、`libufw.so`）并结合猜测，得到 FPKG 结构，用 Kaitai Struct（`.ksy`）描述后解析出：
  - `magic = 66 70 6b 67`（ASCII `fpkg`）
  - `product_name_size = 4`、`product_name`（原文产品代号，占位）
  - `firmware_type = 1`
  - `firmware_version = 905`
  - `firmware_size = 21712896`
  - `checksum_type = 1`、`checksum_size = 20`（20 字节，对应 SHA‑1 长度）
  - `signature_type = 1`、`signature_size = 128`（128 字节，对应 RSA‑1024 长度）
  - `firmware_data`：以 `31 18 10 06` 开头
  - `checksum`（20 字节）、`signature`（128 字节）
- 为什么 `binwalk` 能定位：UBIFS 超级块有固定魔数 `0x06101831`（小端字节序 `31 18 10 06`），`binwalk` 签名库可在此处识别出 UBIFS superblock 及后续 master node。原文 `binwalk` 输出：`0x1C` UBIFS superblock（CRC `0xBF63BF7E`、min I/O 2048、erase block 126976、erase block count 171、max 1000、format version 4、lzo 压缩）、`0x1F01C`/`0x3E01C` 两处 UBIFS master node（highest inode 1265、commit number 0），以及 `/var/log/core` 路径串和 `/bin/sh` 脚本。
- 为什么 `ubireader_extract_files -k` 能还原文件：UBIFS 是 UBI 之上的只读/读写文件系统，`ubi_reader` 工具集按 UBI 头（EC/VID）还原逻辑卷，再按 UBIFS 的超级块/索引节点/数据节点重建目录树并把压缩块（lzo）解压为普通文件；`-k` 保留已有文件。
- 签名的作用边界：设备刷写时验签，故无法把自造 FPKG 刷回设备并得到可执行的 root；但签名不提供保密性，镜像可被任意解包阅读。

## 触发条件

- 已拿到完整固件镜像（OTA 抓包、官网下载、Flash 读取等）。
- 镜像为 FPKG 容器（magic `fpkg`）；或未知格式时可凭 `binwalk`/`strings` 直接搜索内嵌文件系统。
- 具备 `binwalk`、`ubi_reader` 等工具；头部字段含义不明时能反汇编更新/校验库（原文用 `libfpkg.so`、`libufw.so`）。

## 利用步骤

1. 初步识别：`file <image>` 往往只给 `data`；`hexdump -C <image> | head -n 20` 看 magic（原文首 16 字节 `66 70 6b 67 04 ...`）。
2. 解析容器头：反汇编升级相关库或按 magic 搜索结构；原文用 Kaitai Struct 描述 FPKG 并输出各字段（见 PoC）。
3. 定位内嵌文件系统：`binwalk <image> | head`，原文在 `0x1C` 命中 UBIFS superblock，另有 master node、脚本等命中。
4. 从 `0x1C` 起切出 UBIFS 镜像（原文文件 `1C.ubi`），执行 `ubireader_extract_files -k 1C.ubi`，输出目录 `ubifs-root`。
5. 查看还原结果：`ls ubifs-root` → `bin dev etc lib libexec linuxrc mnt proc sbin services sys tmp uImage usr var`；随后读 `/etc/shadow`、`/etc/init.d/*`、`/usr/bin/*` 等推进漏洞分析。
6. 若需运行提取出的程序/守护进程，可配合用户态 qemu（原文在后面对守护进程用静态编译 qemu 做了行为验证）。

## PoC

无 PoC（上述工具命令即可复现）；原文的 FPKG 头字段解析结果（按 Kaitai 输出整理）：

```text
header:
  magic = 66 70 6b 67
  product_name_size = 4
  product_name = <product>       # 原文为产品代号，占位
  firmware_type = 1
  firmware_version = 905
  firmware_size = 21712896
  checksum_type = 1
  checksum_size = 20
  signature_type = 1
  signature_size = 128
firmware_data = 31 18 10 06 7e bf 63 bf a7 37 00 00 ...
checksum = 15 ec a1 c5 55 aa 54 dd f2 54 14 7c ef 1d a3 2a f6 aa ab 8b
signature = 3e db da 40 aa 9f 5b 49 3d a2 00 0f 37 65 22 29 00 cb 4e 73 ...
```

```bash
file <image>
hexdump -C <image> | head -n 20
binwalk <image> | head
ubireader_extract_files -k 1C.ubi
ls ubifs-root
```

## 变体与关联

- 关联 [[iot-ota-http-mitm-firmware-image-capture]]：镜像的获取途径（OTA 明文 HTTP MITM 抓包重放）。
- 关联 [[code-analysis-reverse-firmware-synology-sa-bin-construct-ubi-qemu-user]]、[[code-analysis-reverse-firmware-xiaomi-ax9000-ubi-aarch64-qemu-emulation]]、[[code-analysis-reverse-firmware-openwrt-squashfs-jffs2-overlay]]：其他厂商容器解析 + UBI/SquashFS/JFFS2 提取与仿真。
- 关联 [[code-analysis-reverse-firmware-rootfs-shadow-descrypt-john-crack]]：提取后对 `/etc/shadow` 的破解（原文尝试后放弃）。
- 变体：不同厂商容器 magic/头部各异，无文档时优先反汇编升级库、校验库；可用 Kaitai Struct 固化格式并做批量解析。
- 变体：内嵌 SquashFS/JFFS2 时改用 `unsquashfs`/`jefferson`；遇到 LZMA/XOR 混淆先 `binwalk -E` 或在升级程序里找解密逻辑。
- 变体：容器尾部校验和/签名可用来校验镜像完整性，也提示了头部长度字段（如 `checksum_size`、`signature_size`）在解析时的意义。

## 检测与防御

- 这是离线分析技术；防御在设备侧：固件必须验签（原文设备已实现）并保护签名密钥，及时轮换。
- 需要保密时对固件镜像加密（仅设备可信环境/安全启动可解），否则拿到镜像即可读。
- 减少暴露：固件下载走 HTTPS 防嗅探；公开镜像避免携带调试符号与明文凭据。
