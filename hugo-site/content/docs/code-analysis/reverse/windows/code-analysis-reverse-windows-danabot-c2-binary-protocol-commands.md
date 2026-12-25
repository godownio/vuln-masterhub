---
id: code-analysis-reverse-windows-danabot-c2-binary-protocol-commands
title: DanaBot C2 二进制协议：TCP 443 无 TLS，183 字节 header（命令/affiliate/payload 长度/bot ID/nonce）+ 六条命令（0x454/0x453/0x44c/0x44d/0x44f/0x44e）
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: danabot-c2-binary-protocol-183-byte-header-commands
tags:
- windows
- malware-analysis
- danabot
- banking-trojan
- c2
- protocol
- binary-protocol
- reverse-engineering
- tcp
- header
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1424
  verified_at: '2026-12-20T12:44:40+08:00'
  notes: 已对照原文与图 3–图 12 核对；header 偏移、六条命令、0x44c 拼接格式与卡一致；对 TCP 443 无 TLS 的合理性解释为分析性推断
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-danabot-c2-binary-protocol-commands/
draft: false
kb_aliases:
- DanaBot C2 协议
- DanaBot 二进制协议 183 字节
- DanaBot header 字段布局
- DanaBot 命令 0x44c 0x44d 0x44e 0x44f 0x454
- DanaBot initial beacon 0x453
- 银行木马 TCP 443 无 TLS 二进制协议
- DanaBot Request main component
---

## 一句话结论

DanaBot v2.003 的加载器与主模块全部改为在 TCP 443 上使用**无 TLS** 的自定义二进制协议：每条消息为 183 字节 header + 可选 payload，header 以固定偏移的 DWORD 携带命令（0x08）、affiliate ID（0x0c）、系统架构（0x1c）、Windows 版本（0x20）、命令参数（0x24）、payload 长度 QWORD（0x30）、bot ID（0x39，32 字节）、命令相关 32 字节字段（0x5a，0x44d 时为模块 ID）与 nonce（0x7b，32 字节），其余为随机栈垃圾；六条命令 `0x454`（取主组件）、`0x453`（初始信标）、`0x44c`（取模块 ID 列表）、`0x44d`（取模块）、`0x44f`（取配置）、`0x44e`（回传数据）拼出完整的 C2 交互，响应 header 会回显请求中的大多数 header 字段。

## 原理

- **为什么是 TCP 443 且无 TLS**：v2.003 之前加载器走 HTTP、主模块走二进制协议；v2.003 起所有组件统一走 TCP 443 二进制协议。443 端口通常被出口策略放行（省去隧道），但又不用 TLS，避免证书/握手暴露与流量被中间人解析；自定义二进制帧没有 HTTP 关键词，可避开只做明文规则匹配的 NIDS。
- **183 字节固定 header（图 5 的 Wireshark 抓包示例）**：
  - `0x00` 随机值（垃圾栈）
  - `0x04` 硬编码 -1（DWORD）
  - `0x08` 命令（DWORD）
  - `0x0c` affiliate ID（DWORD）
  - `0x10` 硬编码 1（DWORD）
  - `0x14` 基于线性同余发生器（LCG）的随机值（DWORD）
  - `0x18` 未知计数器（DWORD）
  - `0x1c` 系统架构（DWORD）
  - `0x20` Windows 版本信息（DWORD）
  - `0x24` 命令参数（DWORD）
  - `0x28` 管理员状态（DWORD）
  - `0x2c` 进程完整性级别（DWORD）
  - `0x30` payload 长度（QWORD）
  - `0x38` 下一字段长度（BYTE）；`0x39` bot ID（32 字节）
  - `0x59` 下一字段长度（BYTE）；`0x5a` 命令相关字段（32 字节）
  - `0x7a` 下一字段长度（BYTE）；`0x7b` nonce（32 字节）
  - `0x9b`–header 末尾（0xB6）随机值（栈垃圾）
- **为什么这样设计**：固定偏移让 C2 不做任何协商即可解析（先读 `0x08` 的命令再决定 payload 解析方式）；随机字段/垃圾让每包字节序列都不同，干扰特征匹配；nonce 与 bot ID 让会话可关联；affiliate ID 表明这是多租户（MaaS）架构；响应 header 回显请求的大多数字段，便于样本校验对端。
- **六条命令**（第一条由 loader 执行，其余由主模块执行）：
  - `0x454`（1108）Request main component：loader 向 C2 请求主组件；`0x24` 命令参数为整数 32 或 64，分别请求 x86/x64 版本。响应 payload 为加密数据 + 128 字节 RSA 签名块，解出即由 `rundll32.exe` 执行的主模块 DLL（详见下发解密卡）。
  - `0x453`（1107）Initial beacon：主模块发出的第一条命令，请求与响应均无数据，为上线信标。
  - `0x44c`（1100）Request module identifiers：请求模块 ID 列表；响应 payload 为若干 32 字节十六进制 ID 依次拼接（图 6 抓包中连续 32 字节一段、无分隔符，原文示例 6 条，如 `759CBB3E1B883BDCA23E9052462F641E`）。
  - `0x44d`（1101）Request module：header `0x5a` 处 32 字节字段放目标模块 ID；响应 payload = 1699 字节 subheader + 密文 + 128 字节 RSA 签名块。
  - `0x44f`（1103）Get configuration files：取配置文件。样本收到 183 字节响应 header 后，先向 C2 发 8 个 `0xFF` 字节，然后才接收配置 payload；格式与加密方式同模块。
  - `0x44e`（1102）回传：请求 payload = 656 字节 subheader + 加密数据 + RSA 加密的 session key（详见回传加密卡）；图 8 的标题给出命令号 0x44e。

## 触发条件

- 分析/取证场景：已抓到 DanaBot v2.003 样本与 C2 的 TCP 流量（Wireshark 可直接 Follow TCP Stream 看到明文 hex，因为未用 TLS），或对样本做协议还原。
- 抓到的流是 TCP 443 但首个包不是 TLS ClientHello（0x16 0x03），且包长 ≥183 字节，`0x04` 偏移为 `FF FF FF FF`、`0x10` 偏移为 `01 00 00 00`。

## 利用步骤

1. Wireshark 对疑似 C2 的 TCP 流执行 Follow TCP Stream，确认无 TLS 且报文长度 ≥183。
2. 按上表偏移解析请求与响应 header：`0x08` 命令、`0x0c` affiliate ID、`0x1c` 架构、`0x24` 参数、`0x30` payload 长度、`0x39` bot ID、`0x5a` 命令相关字段。
3. 按命令分派：`0x44c` 响应即模块 ID 清单；`0x44d` 请求的 `0x5a` 即模块 ID；`0x44f` 在响应 header 后紧跟样本发出的 8 个 `0xFF`；`0x44e` 请求即回传包。
4. 密文分别按「下发解密卡」与「回传加密卡」处理；模块 ID 与模块功能对照见下发解密卡（FF1 Sniffer/Proxy、FF2 Stealer、FF3 64 位 Stealer、FF4 RDP、FF5 TOR、FF6 VNC）。

## PoC

```python
import struct

def parse_danabot_header(b: bytes) -> dict:
    assert len(b) >= 183, "header is 183 bytes"
    return {
        "cmd": struct.unpack_from("<I", b, 0x08)[0],
        "affiliate_id": struct.unpack_from("<I", b, 0x0c)[0],
        "arch": struct.unpack_from("<I", b, 0x1c)[0],       # 32 / 64 于 0x454 表示请求的组件位数
        "win_ver": struct.unpack_from("<I", b, 0x20)[0],
        "cmd_arg": struct.unpack_from("<I", b, 0x24)[0],
        "admin": struct.unpack_from("<I", b, 0x28)[0],
        "integrity": struct.unpack_from("<I", b, 0x2c)[0],
        "payload_len": struct.unpack_from("<Q", b, 0x30)[0],
        "bot_id_len": b[0x38],
        "bot_id": b[0x39:0x59],
        "cmd_dependent_32": b[0x5a:0x7a],                  # 0x44d 时为模块 ID
        "nonce": b[0x7b:0x9b],
    }

# 示例：0x44c 响应 payload 为连续拼接的 32 字节 hex 模块 ID（无分隔符）
# ids = [resp_payload.decode()[i:i+32] for i in range(0, len(resp_payload), 32)]
```

## 变体与关联

- 关联：[[code-analysis-reverse-windows-danabot-module-config-decrypt-md5-subheader-key]]（0x44d/0x44f/0x454 下发解密与模块/配置表）、[[code-analysis-reverse-windows-danabot-exfil-rsa-session-key-subheader]]（0x44e 回传 656 字节 subheader 与信封加密）、[[code-analysis-reverse-windows-danabot-c2-ip-dword-decoy-rotation]]（主组件中 DWORD 硬编码的 C2 列表）。
- 同族协议演化：DanaBot 的协议与早期勒索软件 CryptXXX 的 checkin 结构相似（`长度字节 + 32 字节 bot ID + 压缩缓冲区`，解压后含 affiliate ID（7 字节）与版本串（5 字节，如 `1.01`）），且同为 Delphi、同为 TCP 443 自定义协议；DanaBot 版本把载荷升级为 AES-256 + ZLIB 并增加 RSA 信封，被视为同一谱系的进化。
- 边界：`0x18` 计数器、`0x9b` 之后栈垃圾等字段含义原文未明；`0x44e` 的命令号来自图 8 标题；不同版本字段可能变化，需以样本实测为准。

## 检测与防御

- 检测：TCP 443 却非 TLS 的会话；报文头 `offset 4 == 0xFFFFFFFF`、`offset 0x10 == 1`（硬编码 -1/1）；`0x08` 命令值落在 0x44c–0x454；每包固定 183 字节起始；`0x39` 起 32 字节 ASCII hex 形态 bot ID；`0x44f` 前出现 `FF×8`。
- 防御：对 443 端口做协议识别（非 TLS 告警）；出口代理强制 TLS 检查；封禁情报中的 C2 IP（注意 C2 列表含诱饵，见关联卡）；EDR 关注 `rundll32.exe` 拉取主组件 DLL 的进程链。
