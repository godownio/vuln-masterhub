---
id: ctf-misc-chinese-synonym-tradsimplified-text-stego
title: 中文文本隐写提取：繁简字切换计数与同义词组索引各编码 2 bit，拼接二进制转字节还原 flag
type: scenario
domain: ctf
path: ctf/misc
technique: chinese-text-tradsimplified-synonym-bit-stego
tags:
- misc
- stego
- chinese
- text
- synonym
- zhconv
- bit-encoding
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1159
  verified_at: '2026-12-13T13:40:37+08:00'
  notes: 已对照原文与20张图核对；繁简计数与同义词两通道逻辑与脚本一致，原文实跑输出截图吻合；已注明按空格分词同义词通道可能不命中
url: /docs/ctf/misc/ctf-misc-chinese-synonym-tradsimplified-text-stego/
draft: false
kb_aliases:
- 中文文本隐写
- 繁简切换隐写
- 同义词替换隐写
- zhconv 繁简检测
- 论文隐写复现
---

## 一句话结论

载体是一段看似普通的繁体/简体混排中文时，隐写信息可能藏在两个通道：①相邻繁体字之间“连续简体字的计数”编码 2 bit（每遇繁体字输出此前计数并清零）；②预设同义词组（如 好/优/佳、快/迅速/敏捷、大/巨大/庞大）中每个词的选择索引编码 2 bit。按载体文本的顺序把两路 bit 串拼接、每 8 bit 转一个字节，即可提取隐藏信息。

## 原理

- **来源是中文文本隐写论文**：把自然语言文本当载体，用“改写但不改变语义”的手段嵌入信息——繁简转换与同义词替换都是合法的文本变体，人读起来仍是通顺文章。
- **繁简通道（计数编码）**：遍历字符，用 `zhconv.convert(char, 'zh-hans') != char` 判定繁体字；遇到繁体字时把此前累计的简体字数以 2 bit 输出并清零，简体字则计数加一。等价于用“两个繁体字之间夹了几个简体字（0–3）”携带 2 bit。
- **同义词通道（索引编码）**：预先约定若干同义词组，每个词在组内的下标（0–2，2 bit）即携带的比特；提取时对文本分词并查表。
- **拼接与还原**：两路 bit 串按提取顺序拼接后，每 8 位转成字符（`chr(int(bits[i:i+8],2))`），得到 flag 或下一层线索。
- **实现细节与坑**：文章脚本用 `sentence.split()`（按空格）分词，连续中文里几乎切不出单词，同义词通道可能完全不命中；此时有效信息全部来自繁简计数通道。若计数 `count >= 4`，`format(count, '02b')` 会输出 3 位以上，破坏 2 bit 对齐——载体构造时必须保证计数在 0–3，否则需要按实际位宽重新对齐。
- **为什么成立**：载体文本是公开的，编码规则也是公开的，隐蔽性来自“文章语义自然、读者不会注意繁简混用与同义词替换”，而非密码学强度。

## 触发条件

- Misc 题给出一段中文文本（常见是名家散文段落），文中繁简混用或同义词出现得不自然。
- 题面/附件暗示论文、语言学、文本隐写；或提示“数一下”“组”“换一种说法”。
- 能获得同义词组字典（题面给出，或从论文/协议约定中推出）。

## 利用步骤

1. 观察文本：统计繁体字与简体字的分布，找连续简体段长度是否集中在 0–3；找出可构成同义词组的词（好/优/佳 等）。
2. 获取或推导同义词字典与编码规则（每词 2 bit；繁简计数 2 bit）。
3. 逐字符走繁简通道，产生第一路 bit 串；按题面分词规则走同义词通道，产生第二路 bit 串。
4. 按提取顺序拼接 bit 串，每 8 bit 转字节；若出现乱码，调整通道顺序、位序（MSB/LSB）、分组边界。
5. 得到 flag 或下一层线索；用正向编码器回写验证（把 bit 按规则嵌回载体，应还原同一文本）。

## PoC

```python
import zhconv

synonym_groups = [
    ["好", "优", "佳"],
    ["快", "迅速", "敏捷"],
    ["大", "巨大", "庞大"],
]

def bits(text):
    b = ""
    count = 0
    for ch in text:
        if zhconv.convert(ch, "zh-hans") != ch:      # 繁体字：输出计数并清零
            b += format(count, "02b")
            count = 0
        elif zhconv.convert(ch, "zh-hant") != ch:    # 简体字：计数
            count += 1
    for sentence in text.split("。"):
        for word in sentence.split():                # 连续中文需改分词/子串匹配
            for group in synonym_groups:
                if word in group:
                    b += format(group.index(word), "02b")
                    break
    return b

b = bits(open("carrier.txt", encoding="utf-8").read())
print("".join(chr(int(b[i:i+8], 2)) for i in range(0, len(b) - 7, 8)))
```

说明：示例载体为繁简混排散文，原文脚本实跑得到 `flag{5c52c6374a21c8938852d27ac}`；同义词通道按空格分词在连续中文上可能不命中，提取时需按实际文本调整分词方式。

## 变体与关联

- **通道变体**：仅繁简、仅同义词、标点全半角、数字大小写、量词选择、语序调整等都可作为隐蔽通道；提取思路同为“文本变体 → 离散符号 → bit”。
- **分组变体**：每组可能携带 1/2/4 bit（对应 2/3/5 个同义词或更多），繁简计数可能用十进制而非 2 bit；必须按题面/论文确认位宽。
- **关联卡片**：[[ctf-misc-zero-width-unicode-binary-quinary-stego]]（零宽字符编码）、[[ctf-misc-unicode-variation-selector-hex-stego]]（Unicode 变体选择符隐写）、[[ctf-misc-first-last-char-line-stego]]（取行首行尾字符的文本隐写），同属“利用文本合法变体携带比特”的思路。
- **边界**：载体被 OCR/复制粘贴时繁简与字符可能被规范化，导致比特丢失；文章也提到 OCR 识别不可靠，需人工核对原始文本。

## 检测与防御

- **检测**：文本中繁简混用比例异常、同义词反复出现且可分组、连续简体段长度呈小范围分布；统计字符变体分布并与正常语料对比。
- **防御视角**：这类隐写不是加密，只是编码，发现规则即可完整还原；涉密文本应统一繁简、规范用词，并对文本做归一化（繁转简、同义词替换）后再外发。
- **取证**：保留原始文本字节（不经过编辑器/OCR 的规范化），按论文规则离线解码。
