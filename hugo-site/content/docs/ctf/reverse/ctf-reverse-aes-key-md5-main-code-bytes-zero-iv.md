---
id: ctf-reverse-aes-key-md5-main-code-bytes-zero-iv
title: AES 密钥取自程序自身代码：memmove(main, 0x7D0) 后 MD5 作 AES-128-CBC 密钥、零 IV 解密
type: scenario
domain: ctf
path: ctf/reverse
technique: aes-key-md5-main-function-code-bytes-zero-iv
tags:
- ctf
- reverse
- aes
- md5
- self-referential-key
- code-bytes
- zero-iv
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1159
  verified_at: '2026-12-13T13:40:42+08:00'
  notes: 已对照原文与IDA伪代码截图核对；memmove main 0x7D0字节MD5作AES-128密钥、零IV与CyberChef解密结果一致
url: /docs/ctf/reverse/ctf-reverse-aes-key-md5-main-code-bytes-zero-iv/
draft: false
kb_aliases:
- main 函数字节作密钥
- 代码段自引用密钥
- memmove main 0x7D0
- MD5 派生 AES key
- 零 IV CBC
- 自校验密钥
---

## 一句话结论

逆到一个“看起来在加密 flag.txt”的程序时，若反编译里出现 `memmove(buf, main, 0x7D0)` 紧接着 `EVP_DigestUpdate(..., 2000)` 与 `EVP_aes_128_cbc()`，说明 AES 密钥不是常量，而是“main 函数入口起 0x7D0 = 2000 字节机器码的 MD5”，IV 被 `memset` 成 0；因为这 2000 字节就静态躺在二进制里，直接按文件偏移 dump 出来做 MD5，就能用 AES-128-CBC + 零 IV 解密 `flag_enc.txt`，无需动态调试去“找 key”。

## 原理

- **自引用密钥**：`v9 = malloc(0x7D0); memmove(v9, main, 0x7D0);` 把 main 函数起始地址开始的 2000 字节代码复制到堆缓冲区；`EVP_DigestUpdate(ctx, v9, 2000)` 对这 2000 字节做 MD5，`EVP_DigestFinal_ex(..., v20, ...)` 得到 16 字节摘要，作为 `EVP_aes_128_cbc()` 的密钥。
- **IV 为零**：`memset(v21, 0, sizeof(v21))` 后直接把 `v21` 传给 `EVP_EncryptInit_ex`，CBC 的 IV 是全零；这使解密参数完全由二进制自身决定。
- **为什么静态可复现**：`main` 的机器码在编译后固定，`0x7D0` 字节的范围也是立即数；只要在 IDA 里确认 main 的虚拟地址并换算成文件偏移（或直接在 IDA Hex View 里选中 0x7D0 字节复制），就能得到与运行时完全相同的字节序列——所谓“SMC/运行时才出现 key”的直觉是错的。
- **密文形态**：程序把加密结果写到 `flag_enc.txt`；本题该文件内容是 base64 文本，CyberChef 里先 From Base64 再做 AES Decrypt（Key 填 MD5 摘要的 hex，IV 全零，模式 CBC）即可。
- **为什么成立**：客户端程序的完整性只依赖代码本身，代码即密钥；拷贝自身代码属于“自校验”类设计，不提供任何保密强度，反而给逆向者留下完整可复现的密钥材料。

## 触发条件

- 程序对文件做标准分组密码（OpenSSL EVP 接口：`EVP_EncryptInit_ex/Update/Final`），但密钥来自 `memmove`/`memcpy` 的代码段、函数指针或全局表。
- 反编译中能看到拷贝长度（如 0x7D0=2000）与哈希调用（MD5/SHA）串联。
- 密文文件随二进制分发（本题为 `flag_enc.txt`，base64 文本）。

## 利用步骤

1. 反编译定位主流程：确认读入的明文文件、输出密文文件，以及 `memmove(dst, main, 0x7D0)` 与 `EVP_DigestUpdate` 的调用关系。
2. 在 IDA 中取 main 的起始地址，换算为文件偏移（PE：RVA 经节表换算；ELF：按 p_vaddr 换算），dump 0x7D0 字节；或直接在 Hex View 中按长度复制。
3. `hashlib.md5(code_bytes).digest()` 得到 16 字节密钥；确认 IV 为全零（看 `memset` 与 `EVP_EncryptInit_ex` 参数顺序）。
4. 读取密文：若是 base64 文本先解码；用 AES-128-CBC、零 IV 解密，去 PKCS#7 填充。
5. 用相同参数正向加密，应逐字节得到原密文，确认 key/IV/填充全部正确。

## PoC

```python
import base64, hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

# 1) 从二进制文件按 main 的文件偏移取 0x7D0 字节（偏移用 IDA 的 Edit->Segments 换算）
with open("challenge.exe", "rb") as f:
    data = f.read()
main_off = 0x1000            # 示例：main 虚拟地址换算后的文件偏移
code = data[main_off:main_off + 0x7D0]
key = hashlib.md5(code).digest()

# 2) 密文为 base64 文本
ct = base64.b64decode(open("flag_enc.txt", "rb").read())
pt = unpad(AES.new(key, AES.MODE_CBC, iv=b"\x00" * 16).decrypt(ct), 16)
print(pt.decode())
```

说明：拷贝长度 2000（0x7D0）与零 IV 来自反编译伪代码；原题用 CyberChef（From Base64 + AES Decrypt、key 为 MD5 hex、IV 全零）得到 flag。偏移换算与脚本未在本机对原样本复跑。

## 变体与关联

- **密钥材料变体**：拷贝任意函数/整个 .text 段、字符串表、导入表；哈希换成 SHA1/SHA256（截断或直接当密钥）；也常见“key = MD5(自身文件名/自身哈希)”。
- **IV 变体**：全零、固定常量、密文前 16 字节、另一段代码的哈希。
- **算法识别**：`EVP_aes_128_cbc`、`EVP_EncryptUpdate` 循环与 `flag_enc.txt` 这类命名是强指纹；可用 CyberChef 快速试解。
- **关联卡片**：[[ctf-reverse-embedded-shellcode-builds-aes256-key-cbc-decrypt]]（运行时构造密钥的另一类）、[[ctf-reverse-apk-runtime-dex-asset-md5-rc4-vip]]（MD5 派生 RC4 密钥）、[[ctf-reverse-idc-patch-xor-encrypted-code-segment]]（代码段加密/解密）。
- **边界**：若拷贝范围包含运行时重定位/自修改代码（SMC）或 ASLR 相关指针，静态字节与运行时不一致，需要动态 dump；若二进制被加壳，先脱壳再取 main 字节。

## 检测与防御

- **解题侧**：看到“哈希(自身代码) → 分组密码”就按静态字节复现；先用密文回验，避免密钥范围差一字节导致全错。
- **检测特征（逆向）**：`memmove/memcpy` 源地址为函数符号、长度为大立即数，紧接 MD5/SHA 与 EVP 加密初始化；密文文件与程序同目录分发。
- **防御视角**：代码即密钥不构成保密性；需要保密时使用服务端密钥或硬件安全模块，并对客户端敏感数据做真正的密钥管理，而不是从代码段派生。
