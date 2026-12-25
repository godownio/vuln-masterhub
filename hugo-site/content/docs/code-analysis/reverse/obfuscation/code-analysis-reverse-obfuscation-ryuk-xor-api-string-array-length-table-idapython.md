---
id: code-analysis-reverse-obfuscation-ryuk-xor-api-string-array-length-table-idapython
title: Ryuk API 字符串表 XOR 解密：68 条定长 50 字节密文数组(0x1400280D0) + 独立 DWORD 长度数组(0x1400208B0)，5 字节密钥 bZIiQ 按 idx%5 循环，IDAPython 批量解密并按明文 MakeName 重命名
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: ryuk-xor-string-table-length-array-idapython-decrypt
tags:
- ida
- idapython
- reverse
- obfuscation
- string-encryption
- string-decryption
- xor
- malware-analysis
- ransomware
- ryuk
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1441
  verified_at: '2026-12-20T21:44:16+08:00'
  notes: 已对照原文全文与附录 IDAPython 脚本核对：encrypted_strings_array=0x1400280D0、lengths_array=0x1400208B0、num=68、槽位步长 50、key='bZIiQ' 按 idx%5 循环、idc.Dword(lengths_array+i*4) 取长度、get_bytes、MakeName('dec_'+明文)、样本 SHA-256 均与原文脚本一致；PoC 为按原脚本最小化改写（get_bytes/get_many_bytes 兼容）。匿名化：原文附录脚本中的个人作者名与机构名未入卡；勒索信真实邮箱与钱包地址未入卡。未验证点：未取得样本执行解密；数组地址/条目数/密钥仅适用于该样本，换样本需重新标定。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-ryuk-xor-api-string-array-length-table-idapython/
draft: false
kb_aliases:
- Ryuk 字符串解密
- bZIiQ XOR 密钥
- API 字符串长度数组
- IDAPython decryptStrings
- 固定步长 50 字符表
- 0x1400280D0 字符串数组
- 0x1400208B0 长度数组
- 勒索软件 API 名解密
---

## 一句话结论

Ryuk 把要动态加载的 API 函数名以 XOR 密文存成一张**定长 50 字节步长**的字符串表（`encrypted_strings_array = 0x1400280D0`，共 68 条），另用一张 DWORD 长度数组（`lengths_array = 0x1400208B0`）给出每条密文的真实长度；解密算法是单字节 XOR、密钥 `bZIiQ` 按 `idx % 5` 循环；用 IDAPython 按 `offset = base + i*50`、`len = Dword(lengths + i*4)` 逐条 `get_bytes` 后 XOR，并以 `dec_<明文>` 做 MakeName 重命名即可在 IDA 里批量还原全部 API 名。

## 原理

- **数据结构**：密文表基址 `0x1400280D0`，每条占固定 50 字节槽位（不足处补零/填充），第 i 条偏移 = `0x1400280D0 + i * 50`；真实长度不写在槽位里，而是由平行的 `DWORD lengths[68]` 数组（`0x1400208B0`）给出（`idc.Dword(lengths_array + i*4)`）。
- **解密算法**：对密文每个字节 `buf[j] ^ key[j % 5]`，密钥为 ASCII 字符串 `bZIiQ`（5 字节）。属于最简单的重复密钥 XOR 字符串混淆。
- **用途**：解密出的 API 名字符串列表用于按名动态加载函数（GetProcAddress 风格），是勒索核心（注入代码里）动态取 API 的常见做法；IDA 中还原后可给调用点打注释、辅助还原注入/加密流程。
- **为什么用脚本**：68 条字符串逐条手算不现实；脚本一次遍历、打印、重命名，且 IDA 7 之前用 `get_many_bytes`、新版用 `get_bytes`。
- **原文脚本要点**：`encrypted_strings_array = 0x1400280D0`、`lengths_array = 0x1400208B0`、`num_of_encrypted_strings = 68`、`key = 'bZIiQ'`；循环 `range(68)`，`string_length = idc.Dword(lengths_array + i*4)`、`string_offset = encrypted_strings_array + i*50`、`encrypted_buffer = get_bytes(string_offset, string_length)`，逐字节 `chr(ord(val) ^ ord(key[idx % len(key)]))`，最后 `idc.MakeName(string_offset, "dec_" + decrypted_string)`。
- **样本标识**：原文脚本头标注该 Ryuk 样本 SHA-256 为 `8d3f68b16f0710f858d8c1d2c699260e6f43161a5510abb0e7ba567bd72c965b`。
- **边界**：仅当样本确实使用"定长步长密文数组 + 平行长度数组 + 重复密钥 XOR"结构时脚本可直接用；换样本需重新确定数组地址/条目数/密钥与步长。

## 触发条件

- 目标样本为 PE64（基址 0x140000000 系列），密文表与长度表位于 `.data` 等静态可读段。
- 能在 IDA 中做静态分析：先找到引用这两个数组的解密/加载函数（例如循环里同时索引 `base + i*50` 与 `lengths + i*4`）以确认地址。
- IDA 7.x/8.x + IDAPython（`idc`、`idc.Dword`、`idc.get_bytes` 或旧版 `idc.get_many_bytes`）环境。
- 已知密钥 `bZIiQ`（可在解密函数里看到 5 字节常量或 `idx % 5` 的取模常量）。

## 利用步骤

1. 在 IDA 中定位解密函数：搜索对某个数组做 `XOR` 且下标按 `% 5`（或 `% 密钥长度`）循环的循环体，或直接按地址 `0x1400280D0`/`0x1400208B0` 跳到数据段确认数组。
2. 确认参数：条目数（68）、槽位步长（50 字节）、密钥（`bZIiQ`）、长度数组元素宽度（DWORD）。
3. 运行 IDAPython 脚本：按 `offset = ENC + i*50`、`length = Dword(LEN + i*4)` 取密文，逐字节 XOR 解密。
4. 打印结果确认是 API 名（如 LoadLibrary/GetProcAddress 系列），并用 `MakeName("dec_<明文>")` 重命名以在交叉引用中显示。
5. 用还原后的字符串在 IDA 交叉引用查看各 API 调用点，辅助还原注入/加密/动态加载逻辑。

## PoC

IDAPython（按原文脚本逻辑最小化改写）：

```python
import idc, idaapi

ENC = 0x1400280D0          # 密文字符串数组（每条 50 字节步长）
LEN = 0x1400208B0          # DWORD 长度数组
N   = 68
KEY = 'bZIiQ'

get_bytes = getattr(idc, 'get_bytes', None) or idc.get_many_bytes  # IDA <7 兼容

for i in range(N):
    ln  = idc.Dword(LEN + i * 4)
    off = ENC + i * 50
    buf = get_bytes(off, ln)
    s = ''.join(chr(b ^ ord(KEY[j % len(KEY)])) for j, b in enumerate(buf))
    idc.MakeName(off, "dec_" + s)
    print("0x%x : %s" % (off, s))
```

原文说明：运行后在输出窗口得到 68 条解密后的 API 字符串，并对每个槽位重命名。

## 变体与关联

- 既有卡对照：[[code-analysis-reverse-obfuscation-idapython-decompile-feature-match-multi-string-xor-decrypt]]（每串一个解密函数 + 密钥前缀数据块 + 伪代码特征匹配，结构不同）；[[code-analysis-reverse-windows-snake4444-ransomware-string-decrypt-bat-antiforensics]]（运行时解密，动态断点取明文）。
- 同文其他场景：[[code-analysis-reverse-windows-ryuk-three-tier-embedded-victim-rsa-key-aes]]、[[code-analysis-reverse-windows-ryuk-self-image-remote-thread-injection-fixed-base]]、[[code-analysis-reverse-windows-ryuk-taskkill-vssadmin-batch-hkcu-run-svchos]]。
- 变体：若密钥不在密文表旁边而是运行时拼装、或步长/长度数组不同，脚本需重新标定参数；若密文表用 `wchar`（宽字符）需相应改 `get_bytes` 长度与字符宽度。

## 检测与防御

- **威胁检测**：YARA 规则匹配 "定长步长字符串表 + 5 字节 XOR 密钥" 的静态特征（如 `RSA1`、`bZIiQ`、`UNIQUE_ID_DO_NOT_REMOVE`、`PUBLIC` 等字符串均可作为扫描点）；内存扫描解码后 API 名。
- **分析效率**：把"定位长度数组 + 固定步长 + XOR 密钥"脚本化，可快速还原样本并比对家族特征。
- **防御**：此类混淆只为对抗静态分析，不构成防护；检测重点是解密后行为（OpenProcess/VirtualAllocEx/WriteProcessMemory、CryptGenKey、vssadmin 批处理等）。
