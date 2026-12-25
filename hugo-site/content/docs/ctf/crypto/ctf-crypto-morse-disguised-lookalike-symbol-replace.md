---
id: ctf-crypto-morse-disguised-lookalike-symbol-replace
title: 摩斯码伪装字符还原：。→空格、o→点、0→划 预处理后按摩斯表解码（结果转小写）
type: scenario
domain: ctf
path: ctf/crypto
technique: morse-lookalike-symbol-substitution-decode
tags:
- ctf
- crypto
- morse
- classical-cipher
- decoding
- substitution
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1429
  verified_at: '2026-12-20T14:58:35+08:00'
  notes: 已对照原文核对：。→空格、o→.、0→- 替换与摩斯解码结果 4OSJ6NYG7P9DD2Z235AJ 一致，PoC 本地复算通过；未执行原文脚本
url: /docs/ctf/crypto/ctf-crypto-morse-disguised-lookalike-symbol-replace/
draft: false
kb_aliases:
- 摩斯码 伪装字符
- 摩斯码 o 0 替换
- 摩斯码 泡泡 符号替换
- 摩斯码 预处理 替换 解码
- morse lookalike symbol substitution
---

## 一句话结论

当摩斯码的点（`.`）、划（`-`）和分隔符被换成外形相似的字符（如 `o`、`0`、`。`）时，先做字符级还原替换（`。`→空格、`o`→`.`、`0`→`-`），再按标准摩斯表逐组查表解码即可还原明文；示例题解码得 `4OSJ6NYG7P9DD2Z235AJ`，按题目格式要求转小写后提交。

## 原理

- 摩斯码只由点、划、组间分隔构成，符号集极小；出题人常把点划换成视觉近似的占位字符（题面故事多为“电波变成了泡泡”之类），使文本看起来像乱码。
- 还原映射后文本变回标准摩斯串，按空格切分后逐组查表：数字固定 5 位点划（`....-`→4、`.....`→5），字母 1–4 位（`.-`→A、`---`→O、`.---`→J）。
- 组长度能辅助判断：只含两种“点划”符号、组长度在 1–5 之间时基本可确定是摩斯码。
- 解码结果的大小写按题目要求处理：示例先得到大写串，再整体转小写作为最终答案。

## 触发条件

- 给出一串只由少数几种外形相似字符（如 `o`/`0`/`。`）加分隔符组成的文本，整体较长且有明显分组结构；
- 题面暗示摩斯码、点划、电报、电波、泡泡等；
- 存在“两种符号 + 一种分隔符”的三字符结构。

## 利用步骤

1. 观察字符集，确定代表“点”“划”“分隔符”的三种字符（示例为 `o`、`0`、`。`）。
2. 统一替换：`。`→空格（组间分隔）、`o`→`.`、`0`→`-`（注意区分字母 o/数字 0 与大小写）。
3. 按空格切分，逐组查摩斯表解码并拼接。
4. 按题目格式要求（示例为全部转小写）提交答案。

## PoC

```python
raw = open('symbols.txt', encoding='utf-8').read()          # 题面文本（含 。 o 0）
s = raw.replace('。', ' ').replace('o', '.').replace('0', '-')
# s 形如: '....- --- ... .--- -.... -. -.-- --. --... .--. ----. -.. -.. ..--- --.. ..--- ...-- ..... .- .---'
MORSE = {
    '....-': '4', '---': 'O', '...': 'S', '.---': 'J', '-....': '6', '-.': 'N',
    '-.--': 'Y', '--.': 'G', '--...': '7', '.--.': 'P', '----.': '9', '-..': 'D',
    '..---': '2', '--..': 'Z', '...--': '3', '.....': '5', '.-': 'A',
}
out = ''.join(MORSE[x] for x in s.split())
print(out)          # 4OSJ6NYG7P9DD2Z235AJ
print(out.lower())  # 按题目要求转小写后的最终答案
```

## 变体与关联

- 若摩斯码之后还套了十六进制 / 凯撒 / 栅栏等层，见 [[ctf-crypto-morse-hex-ascii-caesar-railfence-chain]]。
- 摩斯也可藏在音频波形、GIF 帧、频谱图里（ctf/misc 与 ctf/forensics 的摩斯卡）；本卡只处理“文本字符伪装”这一层。
- 其他常见伪装字符：`·`/`—`、`1`/`I`、`p`/`q`、全角 `．`/`－` 等，思路都是先找一一映射再替换。
- 边界：还原后若出现表中不存在的点划组合，多半是映射方向或分隔符选错，先交换点划映射再试。

## 检测与防御

- 检测：CTF 题目文本极长、字符集极小且能等长分组，优先怀疑摩斯伪装。
- 防御：出题可在摩斯后叠加现代编码/密码；实际通信不使用摩斯码，无通用系统防御需求。
