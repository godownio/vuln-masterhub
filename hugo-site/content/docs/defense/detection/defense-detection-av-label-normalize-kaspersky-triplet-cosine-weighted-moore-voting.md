---
id: defense-detection-av-label-normalize-kaspersky-triplet-cosine-weighted-moore-voting
title: 多引擎 AV 标签归一化加权投票：按 Kaspersky 三段式（类型/平台/家族）拆分，分词+余弦相似度作厂商权重，加权摩尔投票融合恶意样本家族标签
type: scenario
domain: defense
path: defense/detection
technique: av-detection-name-triplet-cosine-weighted-moore-voting
tags:
- detection
- malware
- classification
- label-normalization
- av-vendor
- cosine-similarity
- moore-voting
- threat-intel
- data-cleaning
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1298
  verified_at: '2026-12-15T08:04:53+08:00'
  notes: 已对照原文全文与9张图核对：图01 VT hash 00005083...804b2 61/71 检出；图02 fenci 原文为 ''.join（与文章分词示例不一致，卡内已注明并按示例取空格分隔）；图03 余弦公式；图04 cos_sim numpy 实现（0.5+0.5*cos）；图05 Kaspersky 官网标签页；图06 virus_fam/virus_file/virus_desc 片段；图07 moore 加权投票（count+=virus_company[i]/-=）；图08 Heye→(Trojan-PSW,Win32,Heye)；图09 TSGeneric→(Trojan,Android,TSGeneric)；原文相似度示例 CMC 0.6969/ESET_NOD32 0.7362/ALYac 0.6978/Kaspersky 1.0、9万+样本、作者自述仅目测无真值均与卡一致。原文无版本标记未设 versions；无 CVE；dedup 仅自匹配，其余为不同场景（VT 初筛、API 序列 Transformer 等），dedup_review 成立；无 sources；domain=defense 与 path 首段一致；无赛事名；未复跑。
url: /docs/defense/detection/defense-detection-av-label-normalize-kaspersky-triplet-cosine-weighted-moore-voting/
draft: false
kb_aliases:
- 恶意样本家族分类
- AV 标签归一化
- 多引擎检测名融合
- Kaspersky 标签三元组
- 加权摩尔投票
- 厂商标签相似度权重
- 恶意样本打标签
---

## 一句话结论

把同一恶意样本在多家 AV 引擎的检测名（如 Kaspersky `Trojan.Win32.Agent.td`）拆成「类型 / 平台 / 家族」三元组：以 Kaspersky 的三段式为准，对各家厂商描述按非字母数字符号分词成词袋，用与 Kaspersky 词袋的余弦相似度给厂商排序/赋权，再让相似度当成票数权重、用加权摩尔投票（多数投票）在三元组各位置上选出最终标签，从而把几十家厂商互不相同的检测名归一化成家族标签。

## 原理

- **问题**：同一恶意样本各厂商命名体系不同——如 Alibaba `Trojan:Win32/Agent.5b6e44b1`、CMC `Trojan-Dropper.Win32.Flystud!O`、Kaspersky `Trojan.Win32.Agent.td`、Microsoft `Trojan:Win32/Randrew!rfn`；机器学习检测需要统一标签，直接拿某个厂商名不可靠。
- **Kaspersky 三段式基准**：按点号分段依次取：第 1 段 = 样本类型（Trojan/Worm/Backdoor/Exploit/Adware…）、第 2 段 = 文件格式/平台（Win32/HTML/DOS/AndroidOS/ASP…）、第 3 段 = 家族（Agent/CVE-2010-0188/Miner/Mirai…），最后一段（如 td）视为厂商独有标记略去；每个样本 hash 输出三元组，如 `['Trojan','HTML','Miner']`。
- **分词**：对象是短字符串，用规则分词即可——以「非字母数字字符」作分隔符把 `Trojan:Win32/Randrew!rfn` 切成 `['Trojan','Win32','Randrew','rfn']`（原文代码先收集字符串里非字母数字的字符，逐个 split 再 rejoin/split 得到词数组）。
- **余弦相似度**：把某厂商分词结果与 Kaspersky 分词结果合起来构造词袋词频向量（如 Microsoft `[1,1,1,1,0,0]` 对 Kaspersky `[1,1,0,0,1,1]`，词序 `Trojan,Win32,Randrew,rfn,Agent,td`），按 `cosθ = (x1x2 + y1y2) / (√(x1²+y1²) × √(x2²+y2²))` 计算相似度；相似度越高代表该厂商描述越贴近 Kaspersky 规范。原文实现用到 numpy 矩阵乘法与 `np.linalg.norm`，并返回 `0.5 + 0.5*cos`。
- **厂商排序/权重**：对某样本，对每家厂商算与 Kaspersky 的相似度后聚合（原文按样本对各厂商的相似度累加取均值）；Kaspersky 自身为 1.0；示例：ESET_NOD32 0.7363、ALYac 0.6978、CMC 0.6969。由此得到「与 Kaspersky 距离从小到大」的厂商排名。
- **标签字典**：不爬 Kaspersky 官网（覆盖不全），改为对样本里的 Kaspersky 描述分词后统计构造三个字典：`virus_fam`（恶意软件家族：AdWare、Backdoor、Client-IRC、Client-SMTP…）、`virus_file`（文件格式：ASP、AndroidOS、BAT、DOS、HTML、HWP…）、`virus_desc`（具体描述：APosT、ATM、ATMJackpot…）。对任一厂商描述分词后与字典匹配，命中即填三元组对应位置。
- **顺序提取的缺陷**：按相似度排名顺序取厂商描述、填满三元组即停，一开始默认信任 Kaspersky；但 Kaspersky 可能为 None（所以需要回落到其他厂商），且高权重厂商可能误报（Kaspersky 说 Win32、Tencent/Microsoft 说 ASP），顺序提取无法纠错。
- **加权摩尔投票（多数投票）**：谁票权重高听谁的。标准摩尔投票不带权重，这里把票数换成本样本中该厂商的相似度权重 `virus_company[i]`：遍历候选标签列表 `data`，若 `count <= 0` 置换 `candidate`；候选相同 `count += weight`，不同 `count -= weight`（非配置/非所有权重的加权多数投票近似）；遍历结束返回 `candidate`。对三元组各位置分别投票，输出最终标签如 `('Trojan-PSW','Win32','Heye')`、`('Trojan','Android','TSGeneric')`。
- **为什么可行**：把「标签体系最规范的厂商」当锚点，用文本相似度衡量其余厂商的信任度，再在「多数一致 + 信任加权」之间折中，能压制个别高排名厂商的噪声；本质是廉价可落地的数据清洗方案（作者自述因时间人力所限从简，无标注真值，效果仅目测，属经验方法）。

## 触发条件

- 手里有大量（原文 9 万+）多引擎扫描结果（virusshare/VirusTotal 导出的 `{hash, {engine: detection_name}}` 结构），需要为每个样本产出统一家族标签。
- 多数引擎的检测名是「分隔符 + 单词」结构、Kaspersky 的命名大体可拆成三段式（类型.平台.家族.标记）。
- 有 Python + numpy 环境（NLTK/string 分词、余弦相似度计算不依赖重型模型）。
- 结果为启发式标签，适合做后续特征提取/机器学习的粗标注；有标注真值时应做校验。

## 利用步骤

1. 拉取样本的厂商检测名表（示例 hash `00005083...804b2` 61/71 引擎检出，各引擎名互异），确认 Kaspersky 命名三段式规律。
2. 写分词函数 `fenci(x)`：挑出字符串中非字母数字的字符作为分隔符去除/切分，返回词数组；验证 `Trojan:Win32/Randrew!rfn` → `['Trojan','Win32','Randrew','rfn']`。
3. 对每家厂商的描述与 Kaspersky 的描述分词、建词袋词频向量、算余弦相似度（`cos_sim`，numpy 实现）；对每个样本按各厂商相似度求和取均值，得到厂商排名/权重。
4. 收集样本里 Kaspersky 描述的分词，统计出三个标签字典 `virus_fam` / `virus_file` / `virus_desc`。
5. 先按相似度排名顺序，对每家厂商的描述分词并与三个字典匹配填充三元组（作为基线/候选表）；记录 Kaspersky 为 None 的样本需要回落。
6. 把每个位置的所有候选标签按厂商排名顺序放进 `data`，同时传对应厂商权重 `virus_company[i]`，用加权摩尔投票 `moore(data)` 求该位置最终标签。
7. 三元组拼起来即样本家族标签：如 `('Trojan-PSW','Win32','Heye')`、`('Trojan','Android','TSGeneric')`。
8. 无真值时抽样目测评估；有资源时补充置信度/阈值、只用高相似度厂商投票、人工抽检修正。

## PoC

```python
# 原文代码骨架（Python 2 风格 xrange；numpy）
import string

def fenci(x):
    # 分词数组的构建：去掉所有非字母数字字符后按空白切分
    legel = string.uppercase + string.lowercase + string.digits
    spec = [i for i in x if i not in legel]
    for illegal in list(set(spec)):
        x = ' '.join(x.split(illegal))   # 原文截图写作 ''.join(x.split(illegal))，与文章 ['Trojan','Win32','Randrew','rfn'] 分词示例不符，按其示例应为以空格分隔
    return x.split()

import numpy as np
def cos_sim(vector_a, vector_b):
    # 余弦相似度计算
    np.seterr(invalid='ignore')
    vector_a = np.mat(vector_a)
    vector_b = np.mat(vector_b)
    num = float(vector_a * vector_b.T)
    denom = np.linalg.norm(vector_a) * np.linalg.norm(vector_b)
    cos = num / denom
    sim = 0.5 + 0.5 * cos
    return sim

# 加权摩尔投票：票数 = 该厂商与 Kaspersky 的相似度权重
def moore(data):
    candidate = ''
    count = float(0)
    for i in xrange(0, len(data)):
        if data[i]:
            if count <= 0:
                candidate = data[i]
            if candidate == data[i]:
                count += virus_company[i]
            else:
                count -= virus_company[i]
    return candidate
```

说明：原文未给出完整数据管线与词表（只摘录上述核心函数与字典片段 `virus_fam`/`virus_file`/`virus_desc`），`fenci` 的分隔符处理细节以文章分词结果为准；作者自述结果仅目测、无标注真值，未复跑。

## 变体与关联

- 变体：权重来源可换成厂商置信度、样本量、历史准确率等多维指标（原文讨论过熵权法等多指标赋权，因成本放弃）；投票算法可换简单多数/加权平均；标签体系可换成其他规范厂商（如 ESET）。
- 变体：与机器学习结合——本管线作为「打标签→特征提取→训练分类器」的前置数据清洗步骤（原文项目背景即先汇聚统一标签再对流量和行为做特征提取与机器学习检测）。
- 关联：[[defense-detection-malware-api-sequence-transformer]]（下游：动态 API 序列恶意家族分类基线）、[[defense-detection-access-log-tfidf-dbscan-anomaly]]（同类日志文本特征/聚类检测）。
- 边界：Kaspersky 描述缺失或命名不符三段式时三元组不完整；无真值标注无法量化准确率；厂商误报多且权重接近时会选错；文本分词规则简单、对家族别名/多词家族名覆盖有限。

## 检测与防御

- 这是防守方的威胁情报数据清洗方法，不是攻击链。
- 方法要点：锚定规范厂商 + 文本相似度加权 + 加权多数投票可快速得到可用标签；上线前应抽样人工核验、保留原始厂商标签与投票明细以便审计。
- 改进：为权重设置最小样本量与置信度阈值；Kaspersky 缺失时回退到次规范厂商；跨样本一致性校验（同家族样本的标签应聚在同一类）；用少量标注集评估准确率并校准权重。
