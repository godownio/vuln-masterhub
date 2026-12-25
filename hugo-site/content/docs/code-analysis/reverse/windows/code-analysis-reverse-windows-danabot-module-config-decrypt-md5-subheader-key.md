---
id: code-analysis-reverse-windows-danabot-module-config-decrypt-md5-subheader-key
title: DanaBot 下发载荷解密：1699 字节 subheader 清零两个长度字段后取 MD5 大写十六进制作 CryptDeriveKey 输入，AES-256-CBC 零 IV，可选 ZLIB，尾部 128 字节 RSA 签名，DLL 交 rundll32 执行
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: danabot-module-subheader-md5-zero-lengths-cryptderivekey-aes-cbc
tags:
- windows
- malware-analysis
- danabot
- banking-trojan
- c2
- encryption
- aes
- md5
- cryptderivekey
- zlib
- rsa
- reverse-engineering
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1424
  verified_at: '2026-12-20T12:44:44+08:00'
  notes: 已对照原文与图 7/8/9 核对；1699 字节 subheader 偏移、MD5 大写摘要清零两长度字段、零 IV AES-256-CBC、模块表 FF1–FF6 与配置表均与原文一致
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-danabot-module-config-decrypt-md5-subheader-key/
draft: false
kb_aliases:
- DanaBot 模块解密
- DanaBot 0x44d 解密
- DanaBot 配置解密 0x44f
- DanaBot 主组件解密 0x454
- DanaBot subheader MD5 key
- DanaBot CryptDeriveKey AES-256-CBC 零 IV
- DanaBot 模块 ID FF1 FF2 FF3 FF4 FF5 FF6
---

## 一句话结论

DanaBot 下发的模块（`0x44d`）与配置（`0x44f`）响应 = 1699 字节 subheader + 加密数据 + 128 字节 RSA 签名块；解密 key 不是内置常量：把 subheader 拷贝后将其中的两个长度字段（offset 0 的「subheader+数据总长」QWORD 与 offset 0x692 的「密文长度」QWORD）清零，对整块做 MD5 取**大写十六进制摘要**作为 CryptDeriveKey 的输入派生出 AES key，数据以 16 个 `0x00` 字节为 IV 做 AES-256-CBC 解密，按 subheader 的 ZLIB 标志解压后得到 DLL，由 `rundll32.exe` 执行；loader 请求主组件的 `0x454` 同样用 CryptDeriveKey 派生的 key + 零 IV AES-256-CBC，响应也带 128 字节 RSA 签名块。

## 原理

- **为什么 key 能从 subheader 复算**：subheader 中已有 module name（520 字节宽串）、module filename（520 字节宽串）、module identifier（32 字节）、architecture、type、zlib 标志等元数据，收发双方都有。把两个随数据变化的长度字段（offset 0 与 0x692）清零后对整个 subheader 做 MD5，得到只由元数据决定的摘要；样本与 C2 各自算一次就得到同一 key，无需在网络上传输密钥，换模块/换配置 key 自动跟着变。
- **subheader 字段（1699 字节，图 7）**：
  - `0`：subheader 与数据的总长度（QWORD）
  - `8`：硬编码 -1（DWORD）
  - `0x10`：module name（520 字节宽字符串）
  - `0x218`：module filename（520 字节宽字符串）
  - `0x649`：下一字段长度（BYTE）
  - `0x64a`：module identifier（32 字节）
  - `0x682`：module architecture（DWORD）
  - `0x686`：module type（DWORD）
  - `0x68e`：数据是否 ZLIB 压缩标志（DWORD）
  - `0x692`：加密数据长度（QWORD）
- **key 派生步骤（原文）**：
  1. 复制 1699 字节 subheader 到缓存，并把 offset 0（subheader 和数据长度和，QWORD）与 offset 0x692（解密数据长度，QWORD）清 0；
  2. 对缓存做 MD5；
  3. 哈希的**大写十六进制摘要**作为 CryptDeriveKey 的初始化输入（原文表述「哈希的大写十六进制摘要就是 MD5 哈希本身」）。
- **加解密**：AES-256-CBC，IV 为 16 个 `0x00` 字节；解密后若 `0x68e` 标志为真则先 ZLIB 解压；解出的是 `rundll32.exe` 要执行的模块 DLL。
- **完整性/来源校验**：响应 payload 末尾 128 字节为 RSA 签名块，用样本内嵌 RSA 公钥验证解密得到的数据；签名校验可防假 C2 投喂伪造模块。
- **模块功能表（图 8，模块 ID → 功能）**：`FF1`（原名 Sniffer）→ Proxy；`FF2`（Stealer）→ Stealer module；`FF3`（新）→ 64 位版 Stealer；`FF4`（新）→ RDP module；`FF5`（TOR）→ TOR proxy；`FF6`（VNC）→ VNC。
- **配置文件表（图 9，`0x44f` 下发，格式与加密同模块）**：`BitVideo`/`VVie`（监控进程，或用于截屏/录像）；`KeyBit`/`BitKey`/`VKey`（监控进程，键盘记录）；`BitFiles`/`Vfiles`/`VBit`（待窃取的加密货币钱包文件）；`PosWtFilter`/`PostWFilter`/`VFilter`（待窃取请求的网站列表）；`webinj33`/`uabanks`（代理配置）；`inj25`/`InjectZZ`/`InjectSW`（webinjects，Zeus 风格注入脚本）。

## 触发条件

- 拿到 `0x44d` 模块响应、`0x44f` 配置响应或 `0x454` 主组件响应（抓包或 C2 仿真）。
- 需要按 subheader 原样复算 key：必须保留 1699 字节 subheader 原始内容（只清零那两个长度字段），任何字节偏差都会导致 MD5 不同、解密失败。
- `0x454` 主组件：key 由 CryptDeriveKey 生成、AES-256-CBC 零 IV，但原文未写出其 key 派生细节（如是否同样来自 subheader 摘要），复现时需按样本核对。

## 利用步骤

1. 从 `0x44d` 响应 payload 切出 1699 字节 subheader、`0x692` 处读出的密文长度、以及尾部 128 字节 RSA 签名块。
2. 拷贝 subheader，把 offset 0 与 offset 0x692 的两个 QWORD 清零，做 MD5，取大写十六进制字符串（32 字符）作为 CryptDeriveKey 的 key 材料，派生 AES-256 key。
3. 以 `IV = 16 × 0x00` 做 AES-256-CBC 解密 `payload[1699 : 1699+enc_len]`。
4. 用内嵌 RSA 公钥验证尾部 128 字节签名块与解密结果。
5. 若 `struct.unpack_from("<I", subheader, 0x68e)[0]` 非 0，则 `zlib.decompress` 得到 DLL。
6. `0x44f`：收到 183 字节响应 header 后样本先发 8 个 `0xFF`，再收配置 payload；解密方式同模块（原文：格式与加密与模块类似，但发送不同的配置文件）。
7. `0x454`：loader 的请求参数 32/64 选择 x86/x64 主组件；响应 = 加密数据 + 128 字节 RSA 签名块，解密后即 `rundll32.exe` 执行的主模块 DLL。

## PoC

```python
import hashlib, struct, zlib

def danabot_subheader_key(subheader: bytes) -> str:
    """返回用作 CryptDeriveKey 输入的大写十六进制 MD5 摘要（32 字符）。"""
    assert len(subheader) == 1699
    buf = bytearray(subheader)
    buf[0x000:0x008] = b"\x00" * 8   # offset 0   : 总长度 QWORD 清零
    buf[0x692:0x69a] = b"\x00" * 8   # offset 0x692: 密文长度 QWORD 清零
    return hashlib.md5(bytes(buf)).hexdigest().upper()

def danabot_parse(resp: bytes):
    sub = resp[:1699]
    enc_len = struct.unpack_from("<Q", sub, 0x692)[0]
    is_zlib = struct.unpack_from("<I", sub, 0x68e)[0] != 0
    cipher = resp[1699:1699 + enc_len]
    rsa_sig = resp[1699 + enc_len:1699 + enc_len + 128]   # RSA 签名块（公钥验证）
    return {"key_material": danabot_subheader_key(sub), "cipher": cipher,
            "is_zlib": is_zlib, "rsa_sig": rsa_sig}

# 将 key_material 交给 Windows CryptDeriveKey（CryptAcquireContext + CryptCreateHash 等流程）
# 派生 AES-256 key 后：AES.new(key, AES.MODE_CBC, iv=b"\x00"*16).decrypt(cipher)
# is_zlib 为真时再 zlib.decompress(plain)
```

## 变体与关联

- 关联：[[code-analysis-reverse-windows-danabot-c2-binary-protocol-commands]]（183 字节 header 与六条命令）、[[code-analysis-reverse-windows-danabot-exfil-rsa-session-key-subheader]]（`0x44e` 回传侧的 656 字节 subheader 与 RSA 信封）、[[code-analysis-reverse-windows-danabot-c2-ip-dword-decoy-rotation]]（主组件 C2 列表）。
- 关联手法：[[code-analysis-reverse-windows-danabot-delphi-junk-api-hash-string-dword]]（同族反分析，定位 CryptDeriveKey 调用点前需先还原 API 哈希/加密字符串）。
- 边界：原文只说 key 由 CryptDeriveKey 生成，未给出 CSP 参数（如 provider/AlgId）与「大写十六进制摘要」喂入方式的确切 API 调用；以样本实测为准。1699 是模块 subheader 的长度，配置 subheader 长度原文未给（只说「类似」），解析时应以长度字段为准。

## 检测与防御

- 检测：进程链中 `rundll32.exe` 由未知父进程拉起且模块无签名/路径异常；TCP 443 非 TLS 流量中 `0x44d/0x44f` 报文；内存/磁盘上的 DLL 符合上述 subheader 结构（宽字符串 module name + 32 字节 ID）。
- 防御：EDR 对 `rundll32.exe` 加载网络下载的 DLL 做告警；出口识别 443 非 TLS；封锁 C2；威胁情报匹配模块 ID（FF1–FF6）与配置文件名（webinj33/inj25 等）。
