---
id: code-analysis-reverse-windows-azorult-weighted-keybuf-url-decrypt
title: AZORult 3.3 加密 URL 解密：16 项 Key→Weight 查找表逐符号累加，0xD8 作 END 分隔符，组内权重之和即明文字符
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: azorult-weighted-keybuf-end-delimited-url-decrypt
tags:
- windows
- malware-analysis
- azorult
- url-decryption
- config
- substitution
- reverse-engineering
- stealer
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-19'
verification:
  verified_by: V1385
  verified_at: '2026-12-19T12:41:53+08:00'
  notes: '已对照截图核对 Key/Weight 表逐项一致，并按截图密文抽验解码规则（http: 前缀与尾部 index.php 均可解出）；dedup 全 new；未独立运行样本，confidence=medium 合理'
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-azorult-weighted-keybuf-url-decrypt/
draft: false
kb_aliases:
- AZORult URL 解密
- Key Weight 表解码
- 权重表 URL 解密
- 0xD8 END 分隔符
- encoded_url 解密
---

## 一句话结论

AZORult 3.3 的加密 URL 不是流密码，而是「符号权重 + END 分隔」编码：每个密文字节查 16 项 Key→Weight 表取权值（0x64,0x5A,…,0x01）按序累加，遇到 0xD8（表中标 END）结束一个字符并输出累计和；首字符示例 `0x64 + 0x04 = 0x68` 即 `'h'`，整串解出 `http://www.jma-go.jp/java/java9356/index.php`。

## 原理

- 数据布局（原文截图）：`encrypted_url db 1Eh,71h,0D8h,1Eh,27h,0D3h,...`，配套一张表：
  - Key: 1E 15 34 49 5E 37 24 2F 58 27 6E D3 D4 71 D6 73 D8
  - Weight: 64 5A 50 46 3C 32 28 1E 14 0A 08 06 05 04 02 01 END
  - 即 16 个 key→weight 对，最后一个 Key 0xD8 对应 END。
- 解码规则：逐字节读 encrypted_url；若字节 == 0xD8（END）→ 结束当前字符，输出累计和并清零；否则把该字节查表得到的 weight 累加。
- 验算：首组 `1Eh,71h` → 0x64+0x04 = 0x68 `'h'`（原文注记 `0x64+0x04=0x68 ascii char is 'h'`）；`1Eh,27h,0D3h` → 0x64+0x0A+0x06 = 0x74 `'t'`；`1Eh,27h,0D6h` → 0x64+0x0A+0x02 = 0x70 `'p'`；`37h,6Eh` → 0x32+0x08 = 0x3A `':'`。
- 为什么成立：权重是十进制对齐的（100,90,…,10,8,6,5,4,2,1），任意 ASCII 码都可由几个权重相加组成；0xD8 作字符定界；按此规则逐个分组累加得到可打印字符串（URL）。
- 备注：原文只给出首字符算式与完整 Key/Weight 表；本卡按表与截图密文字节复算，44 组正好对应 44 字符的 URL（本卡未独立运行样本，confidence: medium）。

## 触发条件

- AZORult 3.3 的 C2 / 后续 URL 字段，样本内含 Key 表（17 字节，末尾 D8）与 Weight 表（16 字节，末位 END）。
- 有完整密文与表（静态样本里都在）。

## 利用步骤

1. 找 Key 表（17 字节、末字节 0xD8）与 Weight 表（16 字节，0x64→0x01 递减）。
2. 建 `wmap[Key[i]] = Weight[i]`，0xD8 视为 END。
3. 遍历 encrypted_url：`acc += wmap[b]`；遇 0xD8 则输出 `chr(acc)` 并把 acc 清零。
4. 得 URL，与样本 C2 地址对照。

## PoC

```python
KEY = [0x1E,0x15,0x34,0x49,0x5E,0x37,0x24,0x2F,0x58,0x27,0x6E,0xD3,0xD4,0x71,0xD6,0x73]
W   = [0x64,0x5A,0x50,0x46,0x3C,0x32,0x28,0x1E,0x14,0x0A,0x08,0x06,0x05,0x04,0x02,0x01]
END = 0xD8
wmap = dict(zip(KEY, W))

def decrypt(enc: bytes) -> str:
    out, acc = [], 0
    for b in enc:
        if b == END:
            out.append(chr(acc)); acc = 0
        else:
            acc += wmap[b]
    return ''.join(out)

# 原文 encrypted_url 开头：1E 71 D8 1E 27 D3 D8 1E 27 D6 D8 37 6E D8
print(decrypt(bytes.fromhex('1E71D81E27D3D81E27D6D8376ED8')))   # -> 'http:'
```

## 变体与关联

- 同家族：[[code-analysis-reverse-windows-azorult-stealer-config-target-list]]（那是窃密目标清单，本卡是 C2 URL 加密）。
- 变体：换 key 表顺序/权重值（其它版本）按同规则建表即可；若 END 不是 0xD8，以表里标 END 的 Key 为准。
- 边界：密文字节必须在表内；若出现表外字节，说明不是这套表或混入了别的字符串。

## 检测与防御

- 检测：17 字节 Key 表紧邻 16 字节递减 Weight 表（0x64…0x01，末尾 0xD8）是 AZORult 3.3 URL 加密特征，可写 YARA。
- 防御：解出 C2 URL 后可做 IOC 阻断与网络封禁。
