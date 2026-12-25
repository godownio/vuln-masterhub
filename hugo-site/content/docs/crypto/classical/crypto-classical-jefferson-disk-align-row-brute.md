---
id: crypto-classical-jefferson-disk-align-row-brute
title: 杰弗逊圆盘密码：按密钥选定盘序并把密文字符对齐到第 0 行后，枚举 26 行候选明文
type: scenario
domain: crypto
path: crypto/classical
technique: jefferson-disk-cipher-align-rows-brute
tags:
- crypto
- classical-cipher
- jefferson-disk
- rotary
- brute-force
- ctf
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1022
  verified_at: '2026-12-10T04:04:17+08:00'
  notes: 已对照原文核对：密文 UNEHJPBIUOMAVZ、密钥 [4,2,11,8,9,12,3,6,10,14,1,5,7,13]、14 张乱序字母表、按密钥盘序使密文字符对齐第 0 行（deque.rotate(-idx)）、枚举行 0-25 读候选、可读行 maketysecgreat，均与原文一致。未验证点：卡内 PoC 省略了题面 14 张字母表展开（注为按题面填入），未实际运行复算；原文大小写各试一遍的细节未入卡但无碍。CTF 题无组件版本，未设 affected_versions。
url: /docs/crypto/classical/crypto-classical-jefferson-disk-align-row-brute/
draft: false
kb_aliases:
- 杰弗逊圆盘
- Jefferson Disk Cipher
- 多表轮转密码
- 圆筒密码
- 密码盘对齐爆破
---

## 一句话结论

杰弗逊圆盘（多表轮转）密码用一组标号密码盘和一个密钥决定盘的排列顺序；解密时按密钥第 i 位取对应盘，旋转该盘使密文第 i 个字符落在参考行（第 0 行），把所有盘对齐后逐行读出 26 条候选，其中唯一可读的一行即明文（本题对齐后枚举得到 `maketysecgreat`）。

## 原理

- **密码结构**：圆盘密码由 N 个可独立旋转的密码盘组成，每个盘是一张 26 字母的乱序字母表。密钥给出各位置的盘号顺序（如 `[4,2,11,8,...]`），明文写在圆筒某一行，密文是另一行的横读结果；消息发送方旋转盘组使明文行对齐选定参考行。
- **解密的自由度**：仅凭密文与盘组时，参考行并不确定——对每个盘把密文字符旋转到第 0 行，只是把「密文行」固定为第 0 行；真正的明文可能位于任意一行。因此对所有盘完成对齐后，需要枚举 26 个行号，逐行横向读取候选字符串。
- **可读性筛选**：26 条候选中只有一行是自然语言/题目格式（本题为小写短语），其余为随机字母串。若题目要求固定格式可加前缀/字符集约束自动筛选。
- **与维吉尼亚的区别**：维吉尼亚是逐字符 Caesar 移位（同一字母表不同偏移），杰弗逊圆盘是每个位置使用独立乱序字母表并按盘号排列，属于多表替换 + 轮转的组合；即使知道密文和盘表，也必须知道密钥给出的盘序才能对齐。
- **为什么可行**：盘表乱序但公开时，对齐操作把问题从「搜索所有旋转组合 26^N」降为「固定密文行后枚举 26 行」——因为每个盘的旋转量由「密文字符在该盘字母表中的位置」唯一确定。

## 触发条件

- 题目给出密文、密钥（盘序）与 14/26 等数量的密码盘字母表（或可由图片/源码还原盘表）；
- 密文长度等于盘数，盘表为 26 字母的乱序排列；
- 明文为可读文本（自然语言/flag 片段），可人工或按字符集筛选候选行。

## 利用步骤

1. 按密钥顺序取盘：第 i 个位置使用 `alphabet_tables[key[i]]`。
2. 对每个盘，找到密文第 i 个字符在该盘字母表中的下标 `idx`，将盘左旋 `idx` 位（`deque.rotate(-idx)`），使该密文字符对齐到第 0 行。
3. 枚举行号 0..25，每行按盘序横向读取字符组成候选明文。
4. 人工挑选可读行（或按 flag 前缀/小写字母/词频自动筛选），得到明文后按题目格式提交。

## PoC

```python
import collections

ciphertext = "UNEHJPBIUOMAVZ"
key = [4, 2, 11, 8, 9, 12, 3, 6, 10, 14, 1, 5, 7, 13]
# 题目给定的 14 张乱序字母表（此处省略展开，按题面数据填入）
alphabet_tables = {
    1: "QWXZRJYVKSLPDTMACFNOGIEBHU",  # ... 其余盘同理
    # 2..14 ...
}

disks = []
for i, k in enumerate(key):
    alpha = alphabet_tables[k]
    idx = alpha.index(ciphertext[i])
    d = collections.deque(alpha)
    d.rotate(-idx)          # 密文字符对齐到第 0 行
    disks.append(d)

for row in range(26):
    candidate = ''.join(d[row] for d in disks)
    print(row, candidate)
# 可读行 -> maketysecgreat ; 提交格式 flag{...}
```

## 变体与关联

- 变体：盘表未知时，可由多段已知明文/密文对反推各盘排列；密钥未知但盘表已知时，需在盘序排列空间搜索（N! 较大时用已知明文约束剪枝）。
- 变体：若每个盘旋转量由密钥直接给出（而非由密文推导），则是标准多表替换，按密钥逐位反旋转即可。
- 关联：[[crypto-classical-column-transpose-vertical-read-caesar-shift]]（换位 + Caesar）、[[crypto-classical-keyword-cipher-first-letter-brute-frequency]]（关键字字母表构造）同属古典密码，但杰弗逊圆盘的「按密文位置对齐再枚举行」机制不同。
- 边界：候选行可能有多个近似可读，需结合题目格式或语言模型判断；盘表乱序质量差时行间相关性弱，人工挑选更可靠。

## 检测与防御

- 该卡是古典密码分析技巧；防守意义有限。若在教学/CTF 之外使用，杰弗逊圆盘属于历史手工密码，现代场景应使用标准对称加密并配合密钥管理与认证。
- 对 CTF 出题：可通过打乱盘表、只给部分盘表或叠加二次变换提高难度；对解题者：优先枚举对齐后的 26 行并做可读性筛选，通常秒解。
