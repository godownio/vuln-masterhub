---
id: code-analysis-reverse-obfuscation-bss-section-string-decryption-compile-date-key
title: 恶意样本 .bss 段字符串解密：密钥为编译日期字符串（如 "Aug 16 2018"），按 PE 节表定位 .bss 后原地解密并校验固定常量
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: bss-section-string-decryption-compile-date-key
tags:
- malware-analysis
- reverse
- obfuscation
- string-decryption
- bss
- compile-date
- pe-section
- xor
- ursnif
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1432
  verified_at: '2026-12-20T16:45:15+08:00'
  notes: 已对照原文及截图核对：.bss 节表定位公式(e_lfanew/PE+6/PE+20/+24/0x28 步进)、lstrcpynA(.bss,8) 8 字节比对、strcpy(Aug 16 2018) 编译日期密钥、VirtualAlloc(0,size,0x3000,4)、sub_402989、dword_405498==1936486000(0x736C6E70) 校验、解密后 C2/API 明文字符串均与原文一致；VirtualAlloc 参数说明已更正；原文未给出解密算法；未复现
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-bss-section-string-decryption-compile-date-key/
draft: false
kb_aliases:
- .bss 字符串解密
- 编译日期作密钥
- Aug 16 2018 密钥
- 日期字符串密钥
- PE 节表定位 .bss
- 银行木马字符串解密
---

## 一句话结论

银行木马把关键字符串（C2 URL、API 名等）加密后放进 PE 的 .bss 段，运行期再原地解密：解密函数先用 `lstrcpynA(buf, ".bss", 8)` 拿到节名，按 PE 头遍历节表（e_lfanew → NumberOfSections → 节表起始 = PE + SizeOfOptionalHeader + 24，每项 0x28 字节）找到 .bss；密钥是一个**编译日期字符串**（Ursnif 样本中为 `"Aug 16 2018"`，形如 C 的 `__DATE__` "Mmm dd yyyy"），VirtualAlloc 后在 .bss（或分配的内存）里解密，并用固定常量（本例 `dword == 1936486000` / 0x736C6E70）校验；解密完成后，静态不可见的 URL 等字符串才在内存中出现，调试器里等解密完成 dump 内存即可取明文，或按密钥自行复现解密。

## 原理

- **为什么放在 .bss**：.bss 是未初始化数据段，文件里通常不占磁盘空间（RawSize≈0，VirtualSize 大），适合存放「运行时才写入/解密出来」的数据；静态 `strings` 看不到其中内容，字符串扫描和简单 YARA 都会漏。
- **节表定位**：`e_lfanew = *(DWORD*)(base + 0x3C)`；PE 签名 4 字节之后是 COFF 头：`NumberOfSections` 在 `PE + 6`、`SizeOfOptionalHeader` 在 `PE + 20`；首个 `IMAGE_SECTION_HEADER` 在 `PE + 24 + SizeOfOptionalHeader`，每项 0x28 字节，前 8 字节是节名。原文代码 `v5 = v3 + *(WORD*)(v3 + 20) + 24; v5 += 10（dword）` 即此循环，并用 `lstrcpynA(string1, ".bss", 8)` 得到的 8 字节与节名做 dword 比对。
- **编译日期密钥**：找到 .bss 后 `strcpy((char *)&v15, "Aug 16 2018")` 作为解密密钥——这种 "Mmm dd yyyy" 格式几乎就是 C 编译器的 `__DATE__` 宏，即样本的编译日期，随构建变化、静态看不出与加密数据的关联，是这类木马常用的“可自动生成”的弱密钥来源。
- **解密与校验**：取 .bss 节表的 VirtualAddress/VirtualSize，`VirtualAlloc(0, size, 0x3000, 4)`（0x3000=MEM_COMMIT|MEM_RESERVE，4=PAGE_READWRITE）分配缓冲区，调用解密函数（原文 sub_402989），把结果写到内存，再用 `dword_405498 == 1936486000`（0x736C6E70）做完整性/正确性校验（不符返回错误码，避免解密错误导致后续崩溃）。
- **解密结果**：原文后续步骤里，「解密出 .bss 段的字符串数据」后内存中出现了明文的 C2 地址（`http://<IP>/images/<随机串>/….avi` 形态）与 API 名字符串；安全分析/取证时可在解密完成后 dump 内存或 .bss 直接拿到。
- **限制**：文章没有给出解密子程序（sub_402989）的具体算法，只给出密钥字符串、节定位与校验值；要脱离调试器复现需逆向该函数（常见为与日期密钥的逐字节 XOR/加法循环），或在运行时 dump 解密后的内存。

## 触发条件

- 目标样本把字符串加密放在 .bss（或其它运行时解密段），静态分析看不到明文。
- 能够在调试器中运行样本到达解密点，或能静态还原解密子程序。
- 密钥类字符串（如日期格式字符串）在代码中可被找到；样本重编译/不同构建时该字符串会变化。

## 利用步骤

1. 查 PE 节表确认 .bss 存在且 VirtualSize 明显大于 RawSize（典型「运行期填数据」形态）。
2. 在反汇编中找 `.bss` 字符串引用与节表遍历循环（lstrcpynA + 0x28 步进），找紧随其后的日期格式字符串（如 `"Aug 16 2018"`，可用 YARA/正则搜索 `"[A-Z][a-z]{2} [ 0-9][0-9] 20[0-9]{2}"`）。
3. 在 VirtualAlloc 之后的解密调用处下断，单步到解密结束；在校验（如 `dword == 1936486000`）处确认解密成功。
4. 在调试器里 dump 解密后的 .bss/内存块，`strings` 提取明文（C2 URL、API 名等）；或按还原出的算法 + 密钥自行解密。
5. 记录「密钥 = 样本编译日期」这一特征用于家族识别（同家族样本的密钥随构建日期变化）。

## PoC

```python
# 节表定位 .bss（与原文 v5 = v3 + *(WORD*)(v3+20) + 24; v5 += 10 的循环等价）
import struct
pe = open('unpacked.bin', 'rb').read()
e_lfanew = struct.unpack_from('<I', pe, 0x3C)[0]
num_sec  = struct.unpack_from('<H', pe, e_lfanew + 6)[0]
opt_size = struct.unpack_from('<H', pe, e_lfanew + 20)[0]
off = e_lfanew + 24 + opt_size
for _ in range(num_sec):
    name = pe[off:off+8].rstrip(b'\x00')
    vsize, va = struct.unpack_from('<II', pe, off + 8)
    rawsize = struct.unpack_from('<I', pe, off + 16)[0]
    if name == b'.bss':
        print('VOFF', hex(va), 'VSIZE', hex(vsize), 'RAWSIZE', hex(rawsize))
    off += 0x28
```

```text
# 关键特征字符串/常量（原文样本）
lstrcpynA(buf, ".bss", 8)          ; 节名
strcpy(&v15, "Aug 16 2018")        ; 解密密钥（编译日期）
dword_405498 == 1936486000         ; 解密校验（0x736C6E70）
```

说明：解密算法原文未给出（sub_402989 未展开），以上为定位与提取方法；仅用于授权分析与取证。

## 变体与关联

- 同一样本加载链（自读文件尾 payload、两次进程镂空）：[[code-analysis-reverse-windows-ursnif-loader-self-read-tail-hollowing-bss-date-key-two-stage]]。
- 其他家族字符串解密卡：[[code-analysis-reverse-obfuscation-grandoreiro-string-decryption-triple-base64-diff-xor-aes]]（Grandoreiro 三次 Base64 + 差分异或 + AES）、[[code-analysis-reverse-obfuscation-dridex-api-hash-crc32-xor-key]]（Dridex API 哈希 + XOR key）。
- 变体：密钥不只限于日期字符串，也可能是 `__TIME__`、版本号或硬编码常量；只要在解密循环前找到 `strcpy`/`lstrcpy` 的源字符串即可代入。
- 边界：.bss 可能在解密后被清空/重写，dump 时机要对；不同构建的日期串不同；文中未给出解密算法细节，需逆向或内存 dump 验证。

## 检测与防御

- 检测：静态扫描节表 .bss 且 RawSize 极小/VirtualSize 大，配合 `"[A-Z][a-z]{2} [ 0-9]{2} 20[0-9]{2}"` 日期格式字符串与 lstrcpynA 引用；YARA 匹配 `lstrcpynA` + `".bss"` + 日期串的组合；内存取证时 dump 进程内存对 .bss 区段做 strings。
- 防御：EDR 监控「读自身 PE 节表 + VirtualAlloc 可读写内存 + 循环解密」行为；沙箱中运行样本后做内存扫描；对银行木马类样本按家族特征（节名 + 日期密钥）入库。
