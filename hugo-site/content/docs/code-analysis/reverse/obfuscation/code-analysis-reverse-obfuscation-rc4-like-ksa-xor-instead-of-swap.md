---
id: code-analysis-reverse-obfuscation-rc4-like-ksa-xor-instead-of-swap
title: 魔改 RC4 字符串加密：KSA 循环用 S[i]^=key 代替 j 累加与 swap，静态解密需按样本的错误实现复现（VPNFilter stage 1）
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: rc4-like-ksa-xor-instead-of-swap-string-encryption
tags:
- reverse
- obfuscation
- rc4
- string-encryption
- malware
- vpnfilter
- mips
- x86
- algorithm-variant
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1460
  verified_at: '2026-12-21T06:58:33+08:00'
  notes: 已对照原文（含3张截图）核对：RC4-like SBOX 初始化、KSA 阶段 S[i]^=key[keyidx] 代替 j 累加与 swap（图02 反汇编含 XOR with key but do not swap 注释）、标准 KSA 对照（图03）均与原文一致；PRGA 原文未述已注明。未实机复现。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-rc4-like-ksa-xor-instead-of-swap/
draft: false
kb_aliases:
- RC4 变体 XOR 代替 swap
- RC4 错误 S 盒初始化
- 魔改 RC4 KSA
- VPNFilter RC4 变体
- RC4-like KSA
- 字符串加密 RC4 变体
---

## 一句话结论

VPNFilter Stage 1 样本二进制本身未加壳/混淆，但部分字符串加密存放、运行时才解密；其"类 RC4"算法在 KSA（S 盒置乱）阶段写错了——建立 S[i]=i 后不做 `j=(j+S[i]+key[i]) mod 256` 累加与 `swap(S[i], S[j])`，而是把 S 盒元素逐字节与循环使用的密钥字节异或（`S[i] ^= key[keyidx]`）；用标准 RC4 解密只会得到乱码，必须按样本的错误 KSA 复现，或动态调试直接取解密结果。

## 原理

- **识别特征**：反汇编先出现 "Creates RC4-like SBOX 0-0xFF" 的初始化循环（`S[i]=i`，i 从 0 到 0xFF）；随后进入置乱循环：`movzx eax, byte ptr [keyidx+key_]` 取下一个密钥字节 → `inc keyidx` → `xor [i+S-1], al`（即 S[i] ^= keybyte）→ `cmp keyidx, keylength; setl al; neg eax; and keyidx, eax` 实现 keyidx 到 keylength 后回卷 0 → i 自增到 0x100 结束（i 从 1 起写 S[i-1]，共 256 次，覆盖整个 S 盒）。
- **与标准 RC4 KSA 的差异**：标准 KSA 每轮计算 `j = (j + S[i] + key[i]) % 256` 并 `swap(S[i], S[j])`；样本里没有 j 累加、也没有交换，只是"密钥字节循环异或"（反汇编图注：`XOR with key but do not swap`）。
- **为什么必须复现错误实现**：字符串解密只依赖算法本身。照标准 RC4（或 CyberChef 等现成 RC4）实现得到的 S 盒与样本不一致，解出的是乱码；需按样本的 KSA 逻辑重建 S 盒，或在解密函数调用/返回点下断直接读明文。
- **同源迹象**：原文称这种 RC4 应用方式与 BlackEnergy 样本中一致（推测代码复用/同源）。
- **边界**：原文只给出 KSA 阶段的差异，未给出 PRGA 是否标准、密钥内容与长度、解密函数位置及字符串表；使用时需结合样本补齐。

## 触发条件

- 逆向一个"像 RC4"但静态解密结果不对的样本：先核对 KSA 是否有 j 累加与 swap。
- 样本里有 256 字节 S 盒、key / keyidx / keylength 之类变量，或 IDA 图注出现 RC4-like SBOX。
- 字符串在运行时解密（原文：部分字符串加密保存，只有运行时才解密）。

## 利用步骤

1. 在反汇编中定位 S 盒初始化（`S[i]=i`）与后续置乱循环，确认 KSA 是否有 j 累加与 swap。
2. 若如本例只有 `S[i] ^= key[keyidx]`，按样本逻辑复现 S 盒（见 PoC）。
3. 确认 PRGA 段（是否 `i,j` 双指针 + `S[(S[i]+S[j])%256]` 取密钥流）与密钥；原文未给出，需结合样本验证。
4. 用复现的 KSA+PRGA 解密字符串；或直接在解密函数返回处下断，从内存读取已解密字符串。
5. 用解出的字符串（URL/域名/路径）继续分析。

## PoC

按原文反汇编还原的 KSA 示意（PRGA 原文未说明，需结合样本补全）：

```python
def ksa_xor_variant(key: bytes) -> list[int]:
    """样本 KSA：S[i]=i 后，逐字节 S[i] ^= key[keyidx]（keyidx 循环），无 j 累加、无 swap"""
    S = list(range(256))
    keyidx = 0
    for k in range(256):          # 对应样本 i 从 1 到 0x100、写 S[i-1]
        S[k] ^= key[keyidx]
        keyidx += 1
        if keyidx >= len(key):
            keyidx = 0
    return S
```

## 变体与关联

- [[ctf-reverse-modified-rc4-rounds-sbox]]：其他改轮数 / S 盒初始化的魔改 RC4 识别与"把改动同步到解密脚本"的通用思路。
- [[ctf-reverse-rc4-runtime-sbox-state-dump-prga-replay]]：自定义 KSA 时动调 dump 运行时 S 盒重放 PRGA 的绕过思路。
- [[ctf-reverse-custom-rc4-key-xor37-nibble-swap-decrypt]]：KSA 对密钥字节异或常量 + PRGA 半字节交换的另一变体。
- [[code-analysis-reverse-obfuscation-cryptapi-sha1-rc4-config-decrypt]]：规范 RC4 配置解密的对照。
- 同家族卡：[[pentest-c2-image-exif-gps-deaddrop-stage2-discovery]]、[[pentest-persistence-router-nvram-crontab-reboot-persistence]]。

## 检测与防御

- 检测（样本侧）：YARA/IDA 脚本识别"256 字节 S 盒 + `S[i] ^ key[i % len]` 形态 KSA（无 swap）"、字符串区高熵与运行时解密循环。
- 分析侧：把样本中这类"似 RC4 非 RC4"的自定义 KSA 纳入解密脚本；优先用动态调试取明文，避免静态复现出错。
- 防御：字符串加密只提高逆向成本，不改变行为检测面——按行为/IOC（图片 dead drop 解析、Tor 出网、持久化配置）检测，并监控异常进程与启动项。
