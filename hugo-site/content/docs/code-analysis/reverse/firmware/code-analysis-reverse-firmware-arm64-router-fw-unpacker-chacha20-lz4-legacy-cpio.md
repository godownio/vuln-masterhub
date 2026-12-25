---
id: code-analysis-reverse-firmware-arm64-router-fw-unpacker-chacha20-lz4-legacy-cpio
title: 某企业级路由器 `.all` 固件解包：qemu-aarch64 跑厂商 fw_unpacker 与 chacha20 解密，扫描 LZ4 legacy 块解出 cpio rootfs
type: scenario
domain: code-analysis
path: code-analysis/reverse/firmware
technique: arm64-router-fw-unpacker-chacha20-lz4-legacy-cpio
tags:
- firmware
- unpacking
- decryption
- qemu-user
- aarch64
- chacha20
- lz4
- lz4-legacy
- cpio
- iot
- reverse
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1548
  verified_at: '2026-12-25T19:25:47+08:00'
  notes: 已对照原文及关键截图核对；fw_unpacker/chacha20 输出、enc_Image 55187968、LZ4 偏移 0x9dfc18、12 块 99945472、070701、sohod64.bin 41051852 均一致；厂商/型号与专有文件名已按匿名化要求统一替换，标题已同步。
url: /docs/code-analysis/reverse/firmware/code-analysis-reverse-firmware-arm64-router-fw-unpacker-chacha20-lz4-legacy-cpio/
draft: false
kb_aliases:
- 某企业级路由器固件解包
- 厂商 fw_unpacker 解 .all 整包
- qemu-aarch64 -L 跑 ARM64 厂商工具
- chacha20 nonce 解密 enc_Image
- LZ4 legacy 帧 02 21 4c 18 扫描
- cpio newc 070701 rootfs
- 两层 QEMU 固件仿真前置解包
---

## 一句话结论

某企业级路由器的 `.all` 整包不能直接用 binwalk 拆出完整 rootfs：先在 x86 宿主用 `qemu-aarch64 -L <已解出的 ARM64 rootfs>` 运行厂商自带的 `sbin/fw_unpacker`（`-i fw_4325.all -o build/ -m modelX`）得到 `enc_Image` 与 `nonce`，再用同 rootfs 的 `sbin/chacha20` 以 nonce 解密得约 53 MB 的 `decrypted_Image`；在解密镜像中搜索 LZ4 legacy 帧头 `02 21 4c 18`（本例 0x9dfc18），按「4 字节小端块长度 + LZ4 block」循环解压 12 块得到 99,945,472 字节、魔术 `070701` 的 cpio newc，`cpio -idm` 展开即完整 rootfs（含 `firmware/vqemu/sohod64.bin`、`usr/bin/qemu-system-aarch64`、`usr/bin/routerivshmem`、`firmware/recvCmd`）。

## 原理

- **为何不用 binwalk**：`.all` 是厂商自定义加密容器，不是标准固件格式；文中现象是 binwalk 无法直接拆出完整 rootfs，因此改用厂商自己的解包/解密二进制（`fw_unpacker`、`chacha20`）。
- **为什么套 `qemu-aarch64 -L`**：`fw_unpacker` 与 `chacha20` 是 AArch64 程序，x86 Kali 上只能用 qemu-user 跑；`-L <rootfs>` 给 qemu-aarch64 提供 ARM64 的 ELF 解释器与库前缀（同一份已解出的 `decrypted-4325-rootfs` 里含 `sbin/fw_unpacker`、`sbin/chacha20`），无需自己逆向算法。
- **`fw_unpacker` 产物**：`-m modelX` 为模块/型号参数；成功输出 `Unpackage firmware successfully.`，并在 `-o` 目录写出 `bdk_ver`、`enc_Image`（55,187,968 字节）、`enc_thunder-bootfs-uboot-t81.img`、`fw_release`（1）、`fw_ver`（`4.3.2.5_RC6`）、`linux_ver`、`nonce`（4 字节）、`oid`、`pid`、`uver`、`routermgu_ver`。
- **ChaCha20 解密**：`chacha20 <enc_Image> <decrypted_Image> <nonce>`，nonce 由解包步骤生成的文件直接传入（不需要另外编码）；输出 `decrypted_Image` 约 53 MB。
- **LZ4 legacy 帧结构**：legacy 帧没有标准 frame 头，只有 4 字节魔数 `0x184C2102`（小端字节 `02 21 4c 18`），随后是重复的「4 字节小端压缩块长度 + 原始 LZ4 block」，每块解压上限 8 MB（`lz4.block.decompress(..., uncompressed_size=8*1024*1024)`）；读到越界、长度 0 或异常大（本例用 `> 0x900000` 作 sanity 截断）即停。脚本在 `decrypted_Image` 中 `find` 魔数命中偏移 `0x9dfc18`，循环解出 12 块共 99,945,472 字节。
- **cpio newc 校验**：解压结果前 6 字节是 `070701`（SVR4 newc 无 CRC 格式）；`cpio -idm < initramfs.cpio` 展开即得 rootfs 目录树。这一步不依赖真实设备，也不依赖登录。
- **为何是前置步骤**：解包出的 rootfs 是后续两层 QEMU 仿真的输入（rootfs 里带厂商自己的 qemu-system-aarch64、routerivshmem、recvCmd 与 sohod64.bin）。

## 触发条件

- 已从厂商渠道取得 ARM64 企业路由器（原文为某企业级路由器 4.3.2.5_RC6）的 `.all` 升级整包（样本 `fw_4325.all`）。
- 宿主机（原文为 x86 Kali）有 `qemu-aarch64`、`cpio`、`python3` 且装好 `lz4` 模块（`import lz4.block` ok）、`sha256sum`、`file`、`readelf`、`tar`、`ssh`、`qemu-img`、`qemu-system-aarch64`。
- 有一份可运行的 AArch64 rootfs 提供 `sbin/fw_unpacker` 与 `sbin/chacha20`（原文用已解出的 `decrypted-4325-rootfs`；若没有该 rootfs，需先从前一版固件/其他途径取得同代工具）。
- 目标 `.all` 的型号/版本参数与工具匹配（本例 `-m modelX`）。

## 利用步骤

1. **检查工具与模块**：`command -v qemu-aarch64 qemu-img cpio python3 sha256sum file readelf tar ssh qemu-system-aarch64`；`python3 -c 'import lz4.block; print("lz4.block ok")'`。
2. **厂商解包**：用 qemu-aarch64 的 `-L` 指向 ARM64 rootfs，运行其中的 `sbin/fw_unpacker`：
   `qemu-aarch64 -L "$ROOTFS" "$ROOTFS/sbin/fw_unpacker" -i fw_4325.all -o build/ -m modelX`
   看到 `Unpackage firmware successfully.` 后确认 `build/fw_ver`（4.3.2.5_RC6）、`fw_release`（1）与 `enc_Image`、`nonce` 已生成。
3. **ChaCha20 解密**：`qemu-aarch64 -L "$ROOTFS" "$ROOTFS/sbin/chacha20" build/enc_Image build/decrypted_Image build/nonce`，确认 `decrypted_Image` 约 53 MB。
4. **LZ4 legacy 块扫描解压**：Python 中 `d.find(b'\x02\x21\x4c\x18')` 定位帧头；从 `i+4` 读小端 u32 块长度、从 `i+8` 起取该长度数据做 `lz4.block.decompress(..., uncompressed_size=8*1024*1024)`；每块后读下一 4 字节长度，越界/为 0/>`0x900000` 停止；把结果写到 `initramfs.cpio`。本例打印 `lz4 magic offset: 0x9dfc18`、`blocks: 12 cpio bytes: 99945472 magic: bytearray(b'070701')`。
5. **展开 cpio**：`mkdir -p build/rootfs4325 && (cd build/rootfs4325 && cpio -idm < ../initramfs.cpio)`。
6. **确认关键文件**：`firmware/vqemu/sohod64.bin`（路由器系统主体，41,051,852 字节）、`usr/bin/qemu-system-aarch64`、`usr/bin/routerivshmem`、`firmware/recvCmd`。

## PoC

```bash
# 0) 变量
ROOTFS=/root/Desktop/两层QEMU_干净搭建/source/decrypted-4325-rootfs
mkdir -p build

# 1) 厂商 fw_unpacker（AArch64 程序，qemu-aarch64 -L 提供 ELF 前缀）
qemu-aarch64 -L "$ROOTFS" "$ROOTFS/sbin/fw_unpacker" \
  -i fw_4325.all -o build/ -m modelX
# -> Unpackage firmware successfully.
cat build/fw_ver build/fw_release        # 4.3.2.5_RC6 / 1

# 2) 同 rootfs 的 chacha20 解密
qemu-aarch64 -L "$ROOTFS" "$ROOTFS/sbin/chacha20" \
  build/enc_Image build/decrypted_Image build/nonce
ls -lh build/decrypted_Image             # ~53M

# 3) 扫描 LZ4 legacy 帧并逐块解压（与原文脚本等价的核心逻辑）
python3 - <<'PY'
import struct, lz4.block
d = open('build/decrypted_Image', 'rb').read()
i = d.find(b'\x02\x21\x4c\x18')
assert i >= 0, 'lz4 magic not found'
print('lz4 magic offset:', hex(i))
size = struct.unpack_from('<I', d, i + 4)[0]
off = i + 8
out = bytearray(); blocks = 0
while True:
    if off + size > len(d):
        break
    out += lz4.block.decompress(d[off:off + size], uncompressed_size=8 * 1024 * 1024)
    blocks += 1
    off += size
    if off + 4 > len(d):
        break
    size = struct.unpack_from('<I', d, off)[0]
    off += 4
    if size == 0 or size > 0x900000:
        break
open('build/initramfs.cpio', 'wb').write(out)
print('blocks:', blocks, 'cpio bytes:', len(out), 'magic:', out[:6])
PY
# -> lz4 magic offset: 0x9dfc18
# -> blocks: 12 cpio bytes: 99945472 magic: bytearray(b'070701')

# 4) 解 cpio
mkdir -p build/rootfs4325
(cd build/rootfs4325 && cpio -idm < ../initramfs.cpio)
ls -l build/rootfs4325/firmware/vqemu/sohod64.bin \
      build/rootfs4325/usr/bin/qemu-system-aarch64 \
      build/rootfs4325/usr/bin/routerivshmem \
      build/rootfs4325/firmware/recvCmd
```

原文未给出 `fw_unpacker`/`chacha20` 内部算法细节，PoC 只复现原文命令链与 Python 块解压；`initramfs.cpio` 的 12 块/长度/偏移均来自原文实测输出。

## 变体与关联

- **关联**：固件目录既有另一型号的 FIP 路线解密卡（按 `THUNDER` 分段 → FIP TOC `0xAA640001`/`0x12345678` → `fiptool unpack` 取 BL33 → 硬编码 ChaCha20 key/nonce → 已知偏移 LZ4 → cpio）；本卡是另一型号：厂商自带 `fw_unpacker`+`chacha20` 工具链 + 在解密镜像里扫 LZ4 legacy 帧头。两者型号、解密入口（工具 vs 硬编码 key）、LZ4 定位方式（本卡扫描 `02 21 4c 18` vs 另一卡按已知偏移截取）均不同，不重复。
- **变体：没有厂商解包工具时**。可参考固件目录既有同类卡逆向固件内解密函数，或从旧版本固件/已解出 rootfs 中取同代 `fw_unpacker`/`chacha20`；`-m` 模块参数与 `.all` 型号需匹配。
- **变体：不同压缩格式**。若找不到 `02 21 4c 18`，检查标准 LZ4 frame（`04 22 4d 18`，用 `lz4.frame`）、gzip/LZMA/zstd 魔数；若是厂商自定义头，回到解包出的二进制/脚本确认分派逻辑。
- **关联**：解出的 `sohod64.bin`/rootfs 继续用于两层 QEMU 仿真（见固件仿真相关卡）；本卡只是分析前置步骤，不涉及漏洞利用。

## 检测与防御

- **研究侧**：保留原始 `.all` 与各阶段产物（`enc_Image`/`decrypted_Image`/`initramfs.cpio`）的 sha256；在隔离环境操作，避免误把实验命令套到在网设备。
- **厂商侧**：升级包使用带签名的加密格式、每设备唯一密钥，且不要把解包/解密工具与对应 nonce 放在同一可公开获取的 rootfs 里；固件加密只能提高分析成本，不能替代输入校验与服务加固。
- **检测信号（固件/样本侧）**：`.all` 中出现 `fw_unpacker`/`chacha20`/`enc_Image`/`nonce` 等厂商解包产物名；解密后镜像内出现 LZ4 legacy 魔数 `02 21 4c 18` 后接连续「长度+LZ4 block」，解压产物以 `070701`（cpio newc）开头并含 `sohod64.bin`/`recvCmd`/`routerivshmem` 等文件。
