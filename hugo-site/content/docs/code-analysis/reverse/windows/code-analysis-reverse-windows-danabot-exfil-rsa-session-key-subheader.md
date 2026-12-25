---
id: code-analysis-reverse-windows-danabot-exfil-rsa-session-key-subheader
title: DanaBot 回传加密（0x44e）：656 字节 subheader（affiliate/bot ID/明文 MD5/520 字节宽字符文件名）+ ZLIB + AES-256-CBC 密文 + RSA 加密 session key 附于尾部
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: danabot-exfil-656-byte-subheader-zlib-aes-rsa-session-key
tags:
- windows
- malware-analysis
- danabot
- banking-trojan
- exfiltration
- c2
- protocol
- aes
- rsa
- zlib
- reverse-engineering
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1424
  verified_at: '2026-12-20T12:44:47+08:00'
  notes: 已对照原文与图 3/10/11 核对；656 字节 subheader 偏移、ZLIB+AES-256-CBC+RSA 包 session key、回传文件清单均与原文一致
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-danabot-exfil-rsa-session-key-subheader/
draft: false
kb_aliases:
- DanaBot 回传加密
- DanaBot 0x44e
- DanaBot 数据外传协议
- DanaBot 656 字节 subheader
- DanaBot session key RSA 信封
- DanaBot 截屏 系统信息 Cookies 上传
---

## 一句话结论

DanaBot 主模块用 `0x44e` 向 C2 回传系统信息、截屏等数据时，请求 payload = 656 字节 subheader + ZLIB 压缩后经 AES-256-CBC（key 由 CryptDeriveKey 生成、IV 为 16 个 `0x00` 字节）加密的密文 + 尾部附带的、用样本内嵌 RSA 公钥加密的 session key；subheader 明文携带 affiliate ID、32 字节 bot ID、明文数据的 MD5 十六进制摘要（32 字节）、520 字节宽字符文件名、数据类型、系统时间、时区偏移与密文长度。回传文件包括 `desktopscreen.bmp`（截屏）、`Cookies.txt`（浏览器 Cookie）和 `"System Info"`（系统信息）。

## 原理

- **subheader 字段（656 字节，图 8）**：
  - `0`：总长度（QWORD）
  - `8`：硬编码 -1（DWORD）
  - `0xc`：affiliate ID（DWORD）
  - `0x17`：下一字段长度（BYTE）
  - `0x18`：bot ID（32 字节）
  - `0x38`：下一字段长度（BYTE）
  - `0x39`：明文数据的 MD5 十六进制摘要（32 字节）
  - `0x5a`：文件名（520 字节宽字符串）
  - `0x264`：数据类型（DWORD）
  - `0x270`：系统时间（格式未知，QWORD）
  - `0x280`：时区偏移（DWORD）
  - `0x288`：加密数据长度（QWORD）
- **加密流程（原文）**：数据可经 ZLIB 压缩并用 IV=16×`0x00` 做 AES-256-CBC 加密；AES key 用 CryptDeriveKey 生成；RSA 使用样本内嵌的 RSA 公钥加密 session key，**把 RSA 加密后的 AES（session key）追加到加密数据的尾部**。
- **为什么用 RSA 包 session key**：只有持私钥的 C2 能把尾部 session key 解开再解 AES，抓包/沙箱分析者即使拿到完整 payload，也只能直接读到 subheader 里的元数据（文件名、明文 MD5、bot ID、类型、时间、时区），无法恢复文件内容；subheader 里的明文 MD5 又让 C2 在解密后校验完整性。
- **分清两套加密**：下发（`0x44d`）是「subheader 摘要当 key + RSA 签名验证」；回传（`0x44e`）是「随机 session key 做 AES + RSA 公钥包 session key」。前者可离线复算，后者必须借助 C2 侧私钥或内存抓取。
- **回传文件表（图 11）**：`desktopscreen.bmp` — 截屏；`Cookies.txt` — 存储的浏览器 Cookie；`"System Info"` — 各类系统信息（图 3 中可见 System Info 文本样例：用户名、OS 版本、计算机名、国家、语言、时间、WinKey、桌面分辨率、Uptime、HDD、进程列表、`Version: 2.003 - x32`）。

## 触发条件

- 样本已运行并与 C2 建立会话，抓包中出现 `0x44e` 请求；或分析样本回传代码、做 C2 仿真/检测规则。
- payload 长度 ≥ 656 字节；subheader offset 8 为 `FF FF FF FF`，offset 0x39 处为 32 字节 ASCII 十六进制 MD5。

## 利用步骤

1. 在 TCP 流中定位 `0x44e` 命令，切出 payload，前 656 字节为 subheader。
2. 按上表解析 subheader：文件名（从 0x5a 起 520 字节 UTF-16LE，读到 `\x00` 截断）、数据类型、bot ID、明文 MD5、密文长度 `enc_len`（0x288）。
3. 密文从 `payload[656 : 656+enc_len]` 取（656 = 0x290，正好紧接密文长度字段）。
4. 密文之后紧跟 RSA 加密的 session key（用样本内嵌公钥加密）。没有 C2 私钥无法解出 session key，无法直接 AES 解密；否则可在样本进程内存中截获 session key/AES key，或做 C2 仿真拿到明文。
5. 若要验证语义：文件名、数据类型、明文 MD5、时间、时区可用作传输内容指纹；ZLIB 解压与解密需在拿到 key 后按下发侧同样的 `AES-256-CBC + IV=0` 执行。

## PoC

```python
import struct

def parse_danabot_exfil_subheader(h: bytes) -> dict:
    assert len(h) >= 656
    wide = h[0x5a:0x5a + 520]
    return {
        "total_len": struct.unpack_from("<Q", h, 0)[0],
        "affiliate_id": struct.unpack_from("<I", h, 0xc)[0],
        "bot_id": h[0x18:0x38],
        "plaintext_md5_ascii": h[0x39:0x59],          # 32 字节 ASCII hex
        "filename": wide.decode("utf-16-le", "ignore").split("\x00")[0],
        "data_type": struct.unpack_from("<I", h, 0x264)[0],
        "system_time": struct.unpack_from("<Q", h, 0x270)[0],
        "tz_bias": struct.unpack_from("<I", h, 0x280)[0],
        "encrypted_len": struct.unpack_from("<Q", h, 0x288)[0],
    }

# cipher = payload[656 : 656 + enc_len]
# rsa_wrapped_session_key 紧随其后（尾部），需私钥/内存抓取才能解
```

## 变体与关联

- 关联：[[code-analysis-reverse-windows-danabot-module-config-decrypt-md5-subheader-key]]（下发侧 `0x44d/0x44f/0x454` 解密，subheader 保护与 RSA 签名）、[[code-analysis-reverse-windows-danabot-c2-binary-protocol-commands]]（183 字节 header 与命令分发）。
- 边界：系统时间格式原文标注未知；图 10 抓包示例的文件名与图 11 表列 `desktopscreen.bmp` 写法可能因样本而异（宽串按实际内容读）；session key 的具体生成方式（随机源/CryptGenRandom）原文未写；无 C2 私钥无法独立解出内容。

## 检测与防御

- 检测：TCP 443 非 TLS 大报文；payload 内出现 UTF-16LE 文件名 `desktopscreen.bmp` / `Cookies.txt` / `System Info`；subheader offset 0x39 为 32 字节 ASCII hex；同一 bot 周期性上传。
- 防御：EDR 监控 `BitBlt`/屏幕截取与浏览器 Cookie 文件（`Cookies` SQLite）读取；出网对 443 非 TLS 做协议识别；C2 封禁；沙箱中抓取 session key/内存明文以还原回传内容。
