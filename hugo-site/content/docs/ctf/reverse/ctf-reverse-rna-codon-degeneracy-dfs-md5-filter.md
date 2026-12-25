---
id: ctf-reverse-rna-codon-degeneracy-dfs-md5-filter
title: 生物题逆向：密码子表 DFS 枚举多解 RNA，用 MD5 前缀过滤收敛唯一输入
type: scenario
domain: ctf
path: ctf/reverse
technique: rna-codon-degeneracy-dfs-hash-filter
tags:
- reverse
- rna
- codon
- brute-force
- dfs
- md5
- constraint
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1214
  verified_at: '2026-12-14T04:56:06+08:00'
  notes: 已对照原文全文核对（原文无图片）：蛋白链 17 个氨基酸 index、标准密码子表、MD5 hexdigest()[0:6]=='e03657' 前缀过滤与原文脚本逐项一致；dedup new 成立。
url: /docs/ctf/reverse/ctf-reverse-rna-codon-degeneracy-dfs-md5-filter/
draft: false
kb_aliases:
- 密码子表逆向
- RNA 翻译逆向
- 蛋白质序列还原
- 多解枚举哈希过滤
- codon 爆破
---

## 一句话结论

逆向题里出现 A/U/G/C 碱基与"蛋白质链表"时，程序多半在做 RNA→氨基酸的密码子翻译；由于密码子简并（同一氨基酸对应 1–4 个密码子），仅按目标蛋白序列反推会得到大量等价 RNA，按密码子表 DFS 枚举全部组合、再用程序后续的 MD5 校验（如 `hexdigest` 前缀）过滤，即可收敛到唯一输入。

## 原理

- **密码子表（标准遗传密码）**：Met=AUG；Cys=UGU/UGC；Leu=CUU/CUC/CUA/CUG；Ala=GCU/GCC/GCA/GCG；Arg=AGA/AGG；Phe=UUU/UUC；Ser=UCU/UCC/UCA/UCG；Ile=AUU/AUC/AUA；Asn=AAU/AAC；Val=GUU/GUC/GUA/GUG；Gly=GGU/GGC/GGA/GGG；Lys=AAA/AAG；终止 Stp=UAA/UAG/UGA。
- **程序的判断逻辑**：原文样本先检查起始密码子（AUG）与终止密码子，再把输入按每 3 个碱基一组翻译成氨基酸序列，与内置的目标蛋白质链表比较。翻译是多对一映射，蛋白链相同不代表 RNA 相同。
- **多解性与哈希过滤**：程序还计算输入的 MD5 并与固定值比较（原文用 `hexdigest()[0:6]=='e03657'` 前缀过滤）。把"蛋白链匹配"作为约束生成候选，再用 MD5 校验作为最终判定，就能从指数级候选里找出唯一解。
- **为什么可行**：每个氨基酸的密码子数 1–4，组合规模为各位置密码子数之积；原文 17 个氨基酸的序列在可枚举范围内（脚本直接 DFS 跑完），且 MD5 前缀过滤把候选迅速收敛。
- **DNA 变体**：若程序里是 A/T/G/C，则把 U 换成 T 使用同一张表；起始/终止密码子约束可进一步剪枝。

## 触发条件

- 逆向时识别出碱基字符集（A/U/G/C 或 A/T/G/C）、三联体分组和氨基酸名称/编号常量，或发现内置的蛋白序列链表。
- 程序存在可做过滤的哈希/格式校验（MD5、SHA、flag 格式等）。
- 组合规模可接受（各位置密码子数之积在脚本可跑范围内），或能用哈希前缀提前剪枝。

## 利用步骤

1. 从二进制中提取目标蛋白序列（氨基酸名称或索引数组）及哈希校验条件。
2. 建立"氨基酸 → 密码子列表"映射表（标准遗传密码）。
3. 对每个位置枚举其密码子，DFS 拼接出完整 RNA 串；保留起始/终止密码子约束做剪枝。
4. 对每个候选计算哈希（如 `md5(s).hexdigest()[:6]`），与程序中的期望值比较。
5. 命中的候选按程序要求的格式（如 `flag{...}`）提交；若仍多解，追加程序里的其他校验（长度、字符集、二次哈希）。

## PoC

```python
from hashlib import md5

codons = {
    'Met': ['AUG'], 'Cys': ['UGU', 'UGC'], 'Leu': ['CUU', 'CUC', 'CUA', 'CUG'],
    'Ala': ['GCU', 'GCC', 'GCA', 'GCG'], 'Arg': ['AGA', 'AGG'], 'Phe': ['UUU', 'UUC'],
    'Ser': ['UCU', 'UCC', 'UCA', 'UCG'], 'Ile': ['AUU', 'AUC', 'AUA'],
    'Asn': ['AAU', 'AAC'], 'Val': ['GUU', 'GUC', 'GUA', 'GUG'],
    'Gly': ['GGU', 'GGC', 'GGA', 'GGG'], 'Lys': ['AAA', 'AAG'],
    'Stp': ['UAA', 'UAG', 'UGA'],
}
index = ['Met','Cys','Leu','Ala','Arg','Leu','Phe','Ser','Ile','Leu',
         'Asn','Val','Cys','Gly','Lys','Leu','Stp']   # 从程序提取的蛋白链

def dfs(i, s):
    if i == len(index):
        if md5(s.encode()).hexdigest()[:6] == 'e03657':   # 程序中的校验条件
            print(s)
        return
    for c in codons[index[i]]:
        dfs(i + 1, s + c)

dfs(0, '')
```

## 变体与关联

- **变体**：DNA（T 代 U）；密码子表被自定义/置换（需从程序常量反推映射）；哈希过滤换成 flag 格式、CRC、二次加密校验；用 `itertools.product` 替代 DFS。
- **关联**：同类"多解 + 校验过滤"思路可参考其他逆向题的约束枚举卡；密码子表本身是生物信息学标准表，不是程序私有逻辑。
- **边界**：原文脚本以 MD5 前 6 位十六进制为过滤条件、蛋白链含 17 个氨基酸；实际题目需按程序提取的链与校验值替换。

## 检测与防御

- **对出题方**：若想避免多解，把序列设计为单密码子氨基酸（Met、Trp）占多数，或加入额外唯一校验；否则选手可用哈希过滤枚举。
- **对分析方**：先找哈希/格式校验再枚举，可避免输出海量候选；组合数过大时改用 meet-in-the-middle 或按校验分段剪枝。
- **通用启示**：多对一编码（密码子、Base64、字符映射）的逆向题，反推必须结合至少一个一对一校验才能唯一确定输入。
