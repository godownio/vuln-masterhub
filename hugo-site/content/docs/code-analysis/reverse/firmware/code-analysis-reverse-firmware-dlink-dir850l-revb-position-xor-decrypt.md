---
id: code-analysis-reverse-firmware-dlink-dir850l-revb-position-xor-decrypt
title: D-Link DIR-850L REVB 加密固件解密：逐字节位置相关 XOR (pos%0xFB+1) 叠加循环密钥 wrgac25_dlink.2013gui_dir850l，binwalk 还原 DLOB 头/LZMA/Squashfs
type: scenario
domain: code-analysis
path: code-analysis/reverse/firmware
technique: dlink-dir850l-revb-position-xor-key-decrypt
tags:
- reverse
- firmware
- decryption
- xor
- dlink
- dir850l
- router
- binwalk
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1313
  verified_at: '2026-12-15T22:22:58+08:00'
  notes: 已对照原文全文与8张截图核对：REVB 2.07固件binwalk无输出、revbdec两段异或 (i+j)%0xFB+1 与 key[(i+j)%kl]、密钥 wrgac25_dlink.2013gui_dir850l、解密后binwalk DLOB/LZMA/Squashfs 回显及截图01(2.07登录页)/02(1.14老界面)均与原文一致；未本地复跑。
url: /docs/code-analysis/reverse/firmware/code-analysis-reverse-firmware-dlink-dir850l-revb-position-xor-decrypt/
draft: false
kb_aliases:
- DIR-850L REVB 固件解密
- revbdec
- wrgac25_dlink.2013gui_dir850l
- D-Link 加密固件 XOR 解密
- DIR850LB1_FW207WWb05 解密
- DLOB firmware header 解密
---

## 一句话结论

D-Link DIR-850L REVB（2.07.B05）的固件 `DIR850LB1_FW207WWb05.bin` 直接 `binwalk` 无任何识别结果（已被加密）；用 revbdec 的算法——每个字节先异或「位置相关常量」`(pos % 0xFB) + 1`，再异或循环密钥串 `wrgac25_dlink.2013gui_dir850l` 的对应字节——解出明文固件，`binwalk` 立即认出 DLOB firmware header、LZMA 压缩数据与 Squashfs 文件系统，随后 `binwalk -Me` 解包并可用 firmadyne 仿真出管理登录页。

## 原理

- **加密判定**：REVA 1.14 的固件包是普通 ZIP（含 `DIR850LA1_FW114b07WW.bin` 与 release notes PDF）；REVB 2.07 的 `DIR850LB1_FW207WWb05.bin` 直接 `binwalk` 输出为空，判断为加密固件。
- **算法**（revbdec.c）：按 4096 字节块读文件，维护全局偏移 `i`（累计已处理字节数）；对块内第 j 字节做两次异或：
  - `buffer[j] ^= (i + j) % 0xFB + 1;`（位置相关的 1..251 伪随机常量，周期 0xFB=251）
  - `buffer[j] ^= key[(i + j) % kl];`（与位置同步的密钥流，key 为字符串 `wrgac25_dlink.2013gui_dir850l`，`kl = strlen(key)`）
  - 然后 `write` 输出、`i += len` 继续下一块。
- 两次都是纯异或，操作自反——同一段代码即解密也是加密；密钥与变换都是公开常量，所以任何人都能把该固件还原。
- **为什么可复用**：这是对称流式异或混淆而不是强加密。拿到加密固件后，先看熵/尾部填充判断是真加密还是改 magic；D-Link 该方案用固定 key 的公开解密工具即可，后续按 binwalk 是否识别 DLOB/LZMA/SquashFS 验证。
- **验证**：解密后 `binwalk` 输出 `DLOB firmware header, boot partition: "dev=/dev/mtdblock/1"`（0x0）、`LZMA compressed data ... uncompressed size: 5184868`（0x288C）、PackImg section delimiter（0x1A0074）、`Squashfs filesystem ... compression:lzma ... 2677 inodes`（0x1A0094）。`binwalk -Me` 解包得 rootfs，firmadyne 模拟后浏览器可打开管理登录页（截图 01 为 Firmware Version 2.07 的登录页，02 为老版界面登录页）。

## 触发条件

- 拿到 D-Link DIR-850L REVB 固件（如 `DIR850LB1_FW207WWb05.bin`），`binwalk` 无识别/熵高、确认为加密固件。
- 具备（或从公开工具/社区资料获取）密钥 `wrgac25_dlink.2013gui_dir850l` 与该位置相关 XOR 算法。
- 目标固件采用同一加密方案（DIR-850L REVB 系列）。

## 利用步骤

1. `binwalk DIR850LB1_FW207WWb05.bin` 无任何输出 → 判定为加密固件。
2. 编译 revbdec：`gcc -o revbdec revbdec.c`；运行 `./revbdec DIR850LB1_FW207WWb05.bin wrgac25_dlink.2013gui_dir850l > DIR850LB1_FW207WWb05.decrypted`。
3. `binwalk DIR850LB1_FW207WWb05.decrypted` 确认出现 DLOB firmware header / LZMA / Squashfs。
4. `binwalk -Me DIR850LB1_FW207WWb05.decrypted` 解包 rootfs；firmadyne 仿真后浏览器访问管理页验证（登录界面、Firmware Version 2.07）。
5. 进入后续分析：解出的 `htdocs/cgibin`、`htdocs/web/getcfg.php` 等 Web 组件。

## PoC

解密核心（原文 revbdec.c 节选）：

```c
// gcc -o revbdec revbdec.c
// ./revbdec DIR850LB1_FW207WWb05.bin wrgac25_dlink.2013gui_dir850l > firmware.decrypted
const char *key = argv[2];
int kl = strlen(key);
int i = 0;
while (1) {
    char buffer[4096];
    int len = read(fi, buffer, 4096);
    if (len <= 0) break;
    for (int j = 0; j < len; j++) {
        buffer[j] ^= (i + j) % 0xFB + 1;
        buffer[j] ^= key[(i + j) % kl];
    }
    write(fo, buffer, len);
    i += len;
}
```

解密后 `binwalk` 的预期回显（原文实测）：

```
0             0x0             DLOB firmware header, boot partition: "dev=/dev/mtdblock/1"
10380         0x288C          LZMA compressed data, properties: 0x5D, dictionary size: 8388608 bytes, uncompressed size: 5184868 bytes
1704052       0x1A0074        PackImg section delimiter tag, ...
1704084       0x1A0094        Squashfs filesystem, little endian, version 4.0, compression:lzma, size: 8231815 bytes, 2677 inodes, blocksize: 131072 bytes, created: 2016-03-29 04:08:14
```

## 变体与关联

- **变体**：同类厂商固件常见「单字节 XOR / 尾部 0x80 反推密钥 / 固定 key 流式 XOR」等弱混淆；若固件改了 magic 而非加密，binwalk 仍能出数据体，需先区分。
- **关联**：[[code-analysis-reverse-firmware-tail-0x80-single-byte-xor-decrypt]]（尾部填充反推单字节 XOR 密钥）、[[code-analysis-reverse-firmware-zkteco-updatepackage-xor-keysize-decrypt]]（包尾/包长派生 XOR 密钥）、[[code-analysis-reverse-firmware-imgdecrypt-aes-key-rsa-qemu-recover]]（密钥恢复类）、[[code-analysis-reverse-firmware-dlink-dir816-goahead-qemu-mipsel-emulation]]（D-Link 固件仿真）、[[iot-dlink-dir850l-cgibin-hnap-main-soapaction-strcat-stack-overflow]]（解出固件后的漏洞分析）。
- **边界**：仅适用于该固定 key 的 XOR 方案；对强加密/带签名固件无效。明文判定以 binwalk 是否能识别 DLOB/LZMA/SquashFS 为准。

## 检测与防御

- **固件保护方**：单纯异或/固定密钥混淆不构成保护，应使用带认证加密与签名校验的固件格式，且密钥不可硬编码进可公开的工具。
- **分析侧**：`binwalk` 无结果先看熵与尾部结构，确认是加密而非改 magic，再从公开工具、升级程序或设备端解密函数找算法与密钥。
- **合规**：仅对自有或已获授权的设备固件做解密分析。
