---
id: code-analysis-reverse-firmware-uefi-bios-efi-embedded-pe-xor-key-dump
title: UEFI BIOS 镜像内嵌加密 PE 提取：解包 EFI 模块定位 11 字节循环异或载荷，按固定密钥解密并 dump 二阶段 PE
type: scenario
domain: code-analysis
path: code-analysis/reverse/firmware
technique: uefi-bios-efi-module-embedded-pe-xor-key-dump
tags:
- firmware
- uefi
- efi
- bios
- reverse
- embedded-pe
- xor
- ollvm
- d810
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1155
  verified_at: '2026-12-13T12:43:37+08:00'
  notes: '已对照原文与图38-55核对：binwalk 识别 UEFI 卷、7z/uefi_retool 提取 LoaderDxe、ModuleEntryPoint 中 buf[k] ^= *(sxor + k%11 + 12)，0x3A2C 处 11 字节密钥、0x3A37 密文、0x3A28 长度 0x6C4，解密出 MZ 与二阶段 KEY: 长度 32 三元组流异或，均与图一致；未复测。'
url: /docs/code-analysis/reverse/firmware/code-analysis-reverse-firmware-uefi-bios-efi-embedded-pe-xor-key-dump/
draft: false
kb_aliases:
- UEFI 固件逆向
- BIOS 镜像解包
- OVMF EFI 模块提取
- uefi_retool get-images
- 内嵌 PE 异或解密
- efivars 校验模块
---

## 一句话结论

当可写 BIOS 闪存（如 QEMU `-drive if=pflash,file=bios.bin,readonly=off`）中的定制 EFI 模块负责校验写入 `efivars` 的输入时，可从 BIOS 镜像中解包出对应 EFI 文件（binwalk/7z 或 `uefi_retool.py get-images`），在 `ModuleEntryPoint` 中定位形如 `buf[k] ^= key[k % 11 + 12]` 的循环异或：密钥就位于该循环引用的固定数据地址（长度 11），密钥前的 dword 是密文长度。按该密钥异或内嵌 blob 即得到 `MZ` 开头的二阶段 PE，dump 后继续分析其 `KEY:` 校验与流密钥即可还原出通过校验所需的输入。

## 原理

- **可写 BIOS + 自定义 EFI 模块**：QEMU 以 pflash 方式映射 BIOS 镜像且 `readonly=off`，guest 内对 `/sys/firmware/efi/efivars/<Name>-<GUID>` 的写入会落到 NVRAM；定制 EFI 模块在下次启动时读取该变量并按内置逻辑校验，成功则写入输出变量，由 guest 脚本读出拼接结果。
- **EFI 模块提取**：`binwalk -e bios.bin` 能识别 UEFI PI Firmware Volume、EFI Firmware File System v2、LZMA 压缩数据与 PE；7zip 直接解压或 `python uefi_retool.py get-images <bios.bin>` 可得到 `modules/` 下的 `*Dxe.efi` 文件，按名字（如 LoaderDxe）锁定目标模块。
- **OLLVM 混淆**：目标模块常被 OLLVM 控制流平坦化，IDA 反编译可读性差；用 D810 等插件去掉平坦化后定位 `ModuleEntryPoint`。
- **内嵌加密 blob 的识别**：入口代码中会出现两个可疑常量——一个指向 `db` 形式的紧凑数据块（密文），另一个是长度 dword；随后是循环异或：`for (k = 0; k < size; k++) buf[k] ^= key[k % 11 + 12];`，其中 `key` 是模块内固定地址（示例为 0x3A2C 处的 11 字节），`+12` 是相对某个基址的偏移。密钥前的 dword 字段即密文/明文长度（示例 0x6C4）。
- **为什么直接读密钥即可**：循环的密钥地址是编译期常量且未加密存放在模块里，逆向者无需爆破；把密文与这 11 字节循环异或后，头部出现 `4D 5A`（MZ）即验证正确，尾部剩余填充（示例 0xBD）不影响 PE 解析。
- **二阶段 PE**：解密出的 PE 通常实现真正的输入校验——例如要求输入以 `KEY:` 开头、长度固定为 32，再用三元组 `(xor_byte, start, end)` 数组对流密钥区间逐字节异或后与目标密文比较；把同一变换作用到目标密文即可还原明文输入，回填 efivar 后重启，由 EFI 模块写入输出变量，guest 脚本打印最终结果。

## 触发条件

- BIOS 闪存可写（QEMU pflash `readonly=off`、或实机 SPI 未保护/可刷写），且固件中包含自定义 EFI 模块处理 NVRAM 变量。
- 能从镜像提取 EFI 文件（未加密/未压缩到无法解包），模块可被 IDA/Ghidra 加载。
- 固件内的校验逻辑与密钥是静态常量（对称异或/流密钥），而非依赖外部 TPM/远程服务。

## 利用步骤

1. 分析启动脚本与 guest 脚本：确认 BIOS 可写、efivars 路径（`/sys/firmware/efi/efivars/<Name>-<GUID>`）、输入写入格式（示例 `\x07\x00\x00\x00$input`）与成功后读取的输出变量。
2. 解包 BIOS：`binwalk -e bios.bin` 与 7zip 解压，或 `python uefi_retool.py get-images bios.bin`，在 `modules/` 找到目标 `*Dxe.efi`（名字通常带业务提示）。
3. IDA 加载 EFI，必要时用 D810 去 OLLVM 平坦化，定位 `ModuleEntryPoint`。
4. 找到内嵌 `db` 数据块与循环异或（`k % 11`、密钥基址偏移 `+12`），读取 11 字节密钥与长度 dword（示例 `dword_3A28 = 0x6C4`）；用 Python 或 IDAPython `patch_byte` 把 `buf[i] ^= key[i % 11]` 应用一遍。
5. 检查解密结果头部是否为 `MZ`（必要时修正 PE 头/尾部填充），导出为二阶段 PE。
6. 分析二阶段 PE：还原 `KEY:` 前缀、长度检查与三元组流异或，按同一算法解密目标密文得到输入明文。
7. 把输入写回 efivar（注意 chattr/权限与 `\x07\x00\x00\x00` 前缀格式），重启或触发校验，读取输出变量得到最终结果。

## PoC

```python
# 从 EFI 模块 dump 出的片段示意（地址均为示例）
start = 0x3A37          # 内嵌密文 enc_file 起始
size  = 0x6C4           # 密文前的长度 dword
key   = bytes.fromhex("2CE83EE0BC1A0956B9D994")[:11]  # 循环 +12 处读到的 11 字节
data  = bytearray(module_bytes[start:start+size])
for i in range(size):
    data[i] ^= key[i % 11]
assert data[:2] == b"MZ"       # 解密得到二阶段 PE
open("stage2.exe", "wb").write(data)
```

二阶段流密钥还原（结构示意）：

```python
enc = open("target_enc.bin","rb").read()   # 32 字节目标密文
triples = [(b, s, e) for b, s, e in key_triples]  # (xor_byte, start, end)
out = bytearray(enc)
for b, s, e in triples:
    for i in range(s, e):
        out[i] ^= b
print(out.decode())   # 应得到以 KEY: 开头、长度 32 的明文
```

原文在 QEMU 复现环境中用上述流程还原出输入并拿到最终结果；具体地址、密钥与密文需按目标模块重取，PoC 未在本机执行。

## 变体与关联

- 变体：密钥不紧邻密文时，可通过已知明文头（MZ/PE、固定字符串）反推或结合循环引用的地址直接定位；异或周期也可能不是 11。
- 变体：二阶段载荷可能是 DLL/shellcode、被 LZMA/aPLib 再压缩，或被 Citrix/EDK2 等自定义头包裹，需先解包再解析 PE。
- 变体：efivar 名/GUID 从 guest 脚本或模块字符串中获取；模块可能同时用 `SetVariable` 写输出变量，可在 IDA 中交叉引用确认。
- 关联：[[code-analysis-reverse-firmware-ivanti-coreboot-initrd-xor-key-sector-iv-decrypt]]（固件内 XOR 派生密钥的另一形态）、[[code-analysis-reverse-firmware-imgdecrypt-aes-key-rsa-qemu-recover]]（固件加密镜像密钥恢复）、[[pentest-persistence-uefi-edk2-efi-app-esp-boot-persistence]]（EFI 模块持久化方向，与本卡的提取解密互补）。

## 检测与防御

- 防御：生产固件开启 Secure Boot 并签名校验所有 EFI 模块；BIOS 闪存写保护/只读 pflash；不要把对称密钥与密文一起静态存放在固件中（异或/流密钥均可被离线还原）；敏感校验放到 TPM/远程服务。
- 检测：固件镜像中出现大段高熵 blob 与紧邻的固定长度 dword、11 字节等短密钥；EFI 模块引用 efivars 读写；QEMU 启动参数使用可写 pflash/关闭 Secure Boot 的测试环境。
- 响应：更换固件密钥与校验逻辑、刷新带签名的固件、审计 NVRAM 中的异常变量写入。
