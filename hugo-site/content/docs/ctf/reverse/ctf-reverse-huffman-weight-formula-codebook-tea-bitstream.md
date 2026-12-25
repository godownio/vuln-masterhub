---
id: ctf-reverse-huffman-weight-formula-codebook-tea-bitstream
title: CTF 逆向：按程序内权值公式重建 Huffman 编码表，解码 TEA 解密后的 0/1 位流
type: scenario
domain: ctf
path: ctf/reverse
technique: huffman-weight-formula-codebook-reconstruction-tea-bitstream
tags:
- ctf
- reverse
- huffman
- encoding
- tea
- bitstream
- codebook
cve: []
severity: low
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V871
  verified_at: '2026-11-16T19:40:22+08:00'
  notes: 已对照原文全文与9张图核对：01.png长度41+flag{前缀检查、02.png字母表54字符XOR 0xAA、03.png权值公式43*(i+127)%233、04.png字母/权值配对、05.png gen_code左0右1递归、06.png逐字节编码+8位转十进制、07.png (c-'0')<<(7-i)高位在前、08.png TEA delta 0x9E3779B9/32轮/k取a2[16..19]、09.png key 62797465/2D637466/77656C63/6F6D657E均与卡一致；Solution中TEA解密逆运算与key数组逐字一致，重建码表Python与原文一致，排序敏感性提示与原文一致。已补充原理中TEA小端拆字与解密后字节还原细节。dedup：仅与自身重复；crypto-encoding-identification卡为通用算法识别、huffman-tree-bitstring卡为JSON树形态、modified-tea卡为自定义delta，均非同链，dedup_review成立；dup-scan.json无本卡pair；wiki链接目标均存在。未验证点：未实际运行题解脚本复现flag(原文未给最终明文)；'优先队列建树'为概念性描述，原文Python用排序合并；CTF题无affected_versions。
url: /docs/ctf/reverse/ctf-reverse-huffman-weight-formula-codebook-tea-bitstream/
draft: false
kb_aliases:
- Huffman 逆向
- 码表重建
- 不等长编码解码
- 权值公式建树
- TEA 加密后的位流还原
---

## 一句话结论

当校验程序先把输入按固定字母表的 Huffman 编码压成位串、8 位一组转字节再 TEA 加密，且二进制里没有现成码表、只有权值生成公式时，按公式重建字母表与权值、重放建树过程即可得到每个字符的 0/1 编码；对目标数组 TEA 解密后按高位在前的 8 位分组还原位流，再用重建码表贪心匹配即可唯一解出输入。

## 原理

- Huffman 树由各字符权重决定：程序先用固定字母表（内存中经 XOR 0xAA 混淆）与权值公式 `43*(127+i) % 233` 生成 54 个权重，依次插入优先队列建树，递归时左子树补 0、右子树补 1，得到每个字符的不等长 0/1 编码。
- 前缀码无歧义：任一编码都不是另一编码的前缀，因此从位流开头按长度递增匹配码表，命中即输出该字符并前移，能唯一还原原文。
- 位流到字节：程序把编码后的 0/1 字符串按 8 位一组、高位在前（`(bit - '0') << (7 - i)`）转成整数并作为字节存储，末尾不足 8 位补 `'0'`；TEA 按 x86 小端把每 8 字节拆成两个 32 位字加密，解密后需按小端还原字节再拼回位流；最终与固定 40 字节目标比较。
- TEA 由 delta 常量 `0x9E3779B9` 识别，密钥通过加密函数交叉引用在初始化处取得；32 轮标准 TEA，解密用 `sum=0xC6EF3720` 逆推。
- 重建时的关键细节：建树排序算法影响相同权重的相对顺序，进而影响码表。Python 默认 sort 与题目 C++ 的排序可能不同，需按程序实际顺序重放或直接动态调试取码表；本卡以动态校验码表与重建结果一致为准。

## 触发条件

- CTF crackme / 校验程序中出现固定字母表、整数权值数组或可读的权值公式，并对字符生成不定长 0/1 串。
- 存在位串到字节的打包逻辑与 TEA 类加密（delta 常量、32 轮移位异或混合）。
- 最终结果是输入编码后的密文与固定数组比较，可离线还原。
- 允许静态分析 + 动态调试（用于确认建树顺序/码表）。

## 利用步骤

1. 定位输入检查与最终比较，确认格式约束（如长度 41、前缀 `flag{`）。
2. 定位字母表生成处：常见 XOR 0xAA 之类的简单混淆，以及权值公式（本例 `43*(127+i)%233`）。
3. 按公式与相同排序规则重建 Huffman 树，递归生成码表；用调试器在程序中取实际码表对照，消除排序差异。
4. 找到 TEA 加密函数（搜 delta `0x9E3779B9` 或 FindCrypt），从交叉引用取 4 个 key 字与密文数组，写标准 TEA 解密脚本还原打包字节。
5. 把解密字节按高位在前拼成二进制串，从开头按码表长度递增匹配，命中输出字符并前移，贪心解完整段。
6. 校验解出的字符串满足输入格式并重新加密比对。

## PoC

```python
# 1) 重建字母表与权值（字母表在内存中 XOR 0xAA 混淆后恢复）
alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789!@#%^&*()_+-=[]{};'
weights = [(ch, (43 * (127 + i)) % 233) for i, ch in enumerate(alphabet)]

# 2) 按程序相同排序规则建 Huffman 树，左 0 右 1 生成码表
#    （此处省略建树类；要点：每次取权重最小的两个节点合并，相同权重按程序排序结果）
codebook = {...}          # 每个字符 -> '0101...'
rev = {v: k for k, v in codebook.items()}

# 3) 标准 TEA 解密（delta=0x9E3779B9，sum 从 0xC6EF3720 起，32 轮）
def tea_decrypt(v0, v1, k):
    sum_ = 0xC6EF3720
    for _ in range(32):
        v1 = (v1 - (((v0 << 4) + k[2]) ^ (v0 + sum_) ^ ((v0 >> 5) + k[3]))) & 0xFFFFFFFF
        v0 = (v0 - (((v1 << 4) + k[0]) ^ (v1 + sum_) ^ ((v1 >> 5) + k[1]))) & 0xFFFFFFFF
        sum_ = (sum_ - 0x9E3779B9) & 0xFFFFFFFF
    return v0, v1

# 4) 字节按高位在前拼位流，按码表长度递增贪心匹配
bits = ''.join(bin(b)[2:].rjust(8, '0') for b in decrypted_bytes)
i = 0
out = []
while i < len(bits):
    for L in range(1, 64):
        if bits[i:i+L] in rev:
            out.append(rev[bits[i:i+L]]); i += L; break
```

## 变体与关联

- 关联：[[code-analysis-reverse-crypto-encoding-identification-decrypt]]（TEA delta 与密钥定位）、[[ctf-reverse-modified-tea-custom-delta-little-endian-decrypt]]（TEA 变体）。
- 变体：Huffman 树以 JSON `frequency/left/right` 形式存储时直接解析树，见 [[code-analysis-reverse-obfuscation-huffman-tree-bitstring-string-decode]]。
- 变体：码表不存公式而由样本运行时动态生成时，直接在解码函数返回处断点 dump 明文。

## 检测与防御

- 本题为 CTF crackme，无实际防护对象。
- 防御侧启示：仅靠自定义不等长编码隐藏校验逻辑不可靠——只要建树/权值逻辑在程序内，攻击者可重建码表；应使用带密钥的加密与完整性校验，并避免在本地保留可直接比对的目标值。
