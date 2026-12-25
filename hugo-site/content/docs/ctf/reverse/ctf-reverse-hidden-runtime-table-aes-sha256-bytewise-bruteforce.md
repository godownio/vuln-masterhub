---
id: ctf-reverse-hidden-runtime-table-aes-sha256-bytewise-bruteforce
title: CTF 逆向：运行时隐藏加密表识别（AES S-box/SHA-256 常量表）+ 逐字节爆破还原 64 字节 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: hidden-runtime-table-aes-sha256-bytewise-bruteforce
tags:
- ctf
- reverse
- obfuscation
- aes
- sbox
- sha256
- table-dump
- bruteforce
- ida
cve: []
severity: info
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V934
  verified_at: '2026-11-17T23:02:12+08:00'
  notes: 已对照原文全文与 29/29 图核对：memcmp(Buf1,Buf2,0x200)、srand(0) 随机表、AESEncryptCBC/AESDecryptCBC 0x100/0x200、.data 63 7C 77 7B S-box、16 组 another_array、逐字节 change2 求逆脚本与 0x30-0x7f SHA-256 4 字符爆破均与原文一致；change1/change2 PoC 与图 24/25 脚本结构一致（原文首轮 crypto[i]、次轮 crypto[i+256]）。dedup 与 dup-scan 无同链卡片（twofish 卡仅 related）。未复跑原题。
url: /docs/ctf/reverse/ctf-reverse-hidden-runtime-table-aes-sha256-bytewise-bruteforce/
draft: false
kb_aliases:
- White give
- 隐藏 S 盒
- 运行时生成常量表
- SHA-256 常量表识别
- 逐字节爆破逆变换
---

## 一句话结论

Windows PE 逆向题把提示字符串与关键常量表全部加密或改为运行时生成，静态 IDA 字符串/表中都找不到：靠 `.data` 中标准 AES S-box 识别 AES，靠动态 dump 运行时初始化的 256 字节常量表识别 SHA-256；主逻辑为“64 字节输入 → 每 4 字节 SHA-256 得 512 字节 → 逐字节独立的表变换 → 与 AES 加密密文 memcmp”，因变换逐字节独立且可被动态完整提取，对每个字节枚举 256 个候选即可求逆，再对每 4 字节可打印窗口做 SHA-256 爆破，最终还原 64 字节 flag。

## 原理

- **运行时自解密/自生成的隐藏表**：题目在静态文件中不保存明文提示字符串（如欢迎语、输入提示），运行到特定阶段才用循环解密或生成；常量表同理，静态 `strings`/IDA 字符串窗口几乎为空，导致静态分析直接断线。这类设计的对抗点在于“文件里没有的东西静态找不到”，但运行时内存中一定存在，动态调试即可在解密/初始化完成后 dump。
- **AES 识别**：`.data` 起始处出现标准 AES S-box 的前导字节序列 `63 7C 77 7B F2 6B 6F C5 ...`；配合 `AESEncryptCBC/AESDecryptCBC` 形态的调用（同一缓冲区、0x100/0x200 长度、每块加解密），可直接认定 AES-CBC。
- **SHA-256 识别**：压缩函数由大量 `<<`、`>>`、`&`、`^` 移位异或组成，静态看不出是哪种哈希；动态调试中观察到某段 256 字节表的初始化，dump 后该表数据经搜索比对为 SHA-256 常量表（K 表/H 初值），由此确认前面那段“看不懂的移位内卷”是隐藏了常量表的 SHA-256。这是本文最关键的识别技巧。
- **为什么能逆**：最终校验是 `memcmp(buf1, buf2, 0x200)`，其中 buf2 是运行时 AES 自解密得到的 512 字节密文；buf1 由 64 字节输入经 SHA-256 展开为 16×32 字节，再经过两层变换：先 `buf1[i] = table[buf1[i]]` 的固定置换，再用每轮由 `srand(0)` 固定随机数表派生的 `another_array[n][pos]` 做逐字节运算（`2*((x^0xff)&a)+x-a`，再加位置偏移 `ll` 并取低 8 位）。每一层的每个输出字节只依赖同位置的输入字节，字节之间互不影响，因此对任一位置枚举 0..255 个候选即可求逆，无需推导解析逆函数。
- **SHA-256 前像窗口小**：输入的每 4 个字符做一次 SHA-256，flag 为可打印字符（0x30–0x7e），单个 4 字节窗口只有约 79^4 ≈ 3900 万种组合，逐窗口爆破 SHA-256 摘要即可还原，16 个窗口拼成 64 字节 flag（原文脚本约 7 分钟跑完）。

## 触发条件

- 拿到 Windows 控制台 PE，运行后提示输入 flag，但 IDA/`strings` 中找不到运行时的提示字符串。
- 主函数被大量不透明常量表达式与 `JUMPOUT` 混淆，需要转代码、常量折叠才能读。
- 程序中存在标准 AES S-box（`.data` 或初始化数据），且存在一段运行时生成的 256 字节常量表（SHA-256）。
- 最终校验为 `memcmp`，且前置变换对每个字节独立（可枚举求逆）；SHA-256 前像为短的可打印窗口。

## 利用步骤

1. 运行程序确认交互（如欢迎语与 `please input your flag`），与 IDA 字符串窗口对比，确认字符串/表为运行时解密。
2. 在 IDA 中处理混淆：把 `JUMPOUT` 处按 C 转成代码再 F5；对形如 `2*(~qword_X | C)+(qword_X ^ C)-2*~qword_X` 的常量表达式，将 `qword_X` 通过类型声明改为 `const __int64`（或等价 const 类型），触发 Hex-Rays 常量折叠成固定数值；也可直接动态调试读取比较值。
3. 在数据段按标准 S-box 前导字节确认 AES；在调用点确认 CBC 加解密及使用的 key/iv 来源。
4. 动态调试到常量表初始化循环之后，dump 256 字节表并确认是 SHA-256 常量表；随后 dump `srand(0)` 生成的固定随机表，以及在 `another_array` 初始化循环每次迭代时生成的一组 256 字节表（共 16 组，可用 lazyida/IDAPython 批量 dump）。
5. 用 Python 复刻正向变换（table 置换 + 每组 another_array 的逐字节运算 + 位置偏移），对 512 字节密文逐字节枚举 0..255 求逆，得到 SHA-256 展开后的 512 字节。
6. 将结果转 hex 字符串，按每 64 个字符（32 字节）切分；对每段在可打印字符域暴力枚举 4 字节组合做 SHA-256，与段值比对，命中即得该 4 字符；拼接 16 段得到 64 字节 flag。

## PoC

以下为按原文脚本结构整理的最小骨架（table / another_array / crypto 需按第 4 步动态 dump 后填入；原文分 `crypto[i]` 与 `crypto[i+256]` 两轮处理两个 256 字节块）：

```python
import hashlib

def change1(buf1):                      # 复刻正向逐字节变换（用于核对）
    for m in range(2):
        for n in range(16):
            for ii in range(256):
                buf1[ii + 0x100*m] = table[buf1[ii + 0x100*m]]
            for ll in range(256):
                x = buf1[ll + 0x100*m]
                x = 2*((x ^ 0xff) & another_array[n][ll]) + x - another_array[n][ll]
                x = (x + ll) & 0xff
                buf1[ll + 0x100*m] = x
    return buf1

def change2(i):                         # 对第 i 个字节枚举 256 个输入候选求逆
    for j in range(256):
        k = j
        for n in range(16):
            k = table[k]
            k = 2*((k ^ 0xff) & another_array[n][i]) + k - another_array[n][i]
            k = (k + i) & 0xff
        if crypto[i] == k:              # 第二块改用 crypto[i + 256]
            return j

kkk = [change2(i) for i in range(256)]  # 两轮 256，拼成 512 字节后转 hex
hexstr = ''.join('%02x' % b for b in kkk)
chunks = [hexstr[i:i+64] for i in range(0, len(hexstr), 64)]

flag = ''
for chunk in chunks:                    # 每个 32 字节段 = 4 个 flag 字符的 SHA-256
    for a in range(0x30, 0x7f):
        for b in range(0x30, 0x7f):
            for c in range(0x30, 0x7f):
                for d in range(0x30, 0x7f):
                    m = chr(a) + chr(b) + chr(c) + chr(d)
                    if hashlib.sha256(m.encode()).hexdigest() == chunk:
                        flag += m
print(flag)
```

原文按此流程爆破成功后程序打印 64 字符结果并提示通过；未给出 `flag{}` 外层包装。本卡按原文描述整理，未复跑原题。

## 变体与关联

- 变体：隐藏表可以由 XOR/RC4/AES 解密生成，也可在栈上或堆上逐字节构造；识别思路一致——在初始化/解密循环后下断点 dump，再按常量表特征比对算法。
- 变体：若变换不是逐字节独立，可对整体做符号执行（angr/z3）或按依赖分组分段爆破；若 SHA-256 前像窗口不可打印或过长，则需另找泄漏点（如中间比较、调试内存）。
- 关联：`[[ctf-reverse-twofish-table-dump-decrypt]]`（通过 Q-box/MDS 表识别算法并 dump 表）；`[[ctf-reverse-aes128-aux-table-roundkey-recovery]]`（AES 辅助表泄漏）；`[[code-analysis-reverse-obfuscation-pe-data-section-xor-decode-embedded-pe]]`（PE 数据节整体 XOR、运行时解码字符串表）。
- 边界：本题的“可解性”来自固定 `srand(0)` 随机表和逐字节独立变换；若随机种子来自时间/环境或变换字节间有扩散，点对点爆破不成立，需要动态 dump 完整状态或改用符号执行。

## 检测与防御

- 出题/抗逆向视角：字符串与常量表运行时生成/解密确实能挡住静态分析，但挡不住动态 dump；配合反调试、表使用后擦除、校验内存完整性可提高门槛。
- 分析对策：对表初始化循环下断点批量 dump（IDAPython/lazyida）；看到标准 AES S-box、SHA-256 K 表前导字节可直接判定算法；逐字节独立变换优先枚举而不是硬推逆公式。
- 现实关联：恶意样本同样常用“隐藏 S-box/常量表 + 运行时解密”掩护加密通信；YARA 可匹配标准 AES S-box 与 SHA-256 常量表的字节序列，内存取证可直接 dump 解密后的表。
