---
id: ctf-misc-gif-frame-hash-morse-symbol-map
title: GIF 逐帧哈希分类映射摩斯：四种帧类型按 MD5 分成 −/./空格，分隔帧剔除后拼摩斯串解码
type: scenario
domain: ctf
path: ctf/misc
technique: gif-frame-hash-morse-symbol-map
tags:
- ctf
- misc
- gif
- morse
- md5
- stego
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1140
  verified_at: '2026-12-13T09:37:02+08:00'
  notes: 已对照原文与图39/40/41核对：帧MD5四类映射(-/./空格/黑色分隔剔除)、258帧脚本与摩斯串解码结果一致；最近候选为GIF帧时长类卡，不同链；卡片无比赛名与flag
url: /docs/ctf/misc/ctf-misc-gif-frame-hash-morse-symbol-map/
draft: false
kb_aliases:
- GIF 帧摩斯
- 逐帧 MD5 映射
- 帧内容哈希符号表
- 黑色分隔帧
- 多帧图片摩斯密码
---

## 一句话结论

把 GIF 拆成 PNG 帧后，若帧内容只有少数几种重复图案，可用文件的 MD5 给每帧分类，把各类映射为摩斯符号（`-`、`.`、空格），把纯黑分隔帧标记为不处理，按顺序输出即得到摩斯串，再用 Morse Code 解码。

## 原理

- GIF 是逐帧图片序列，帧可以承载离散符号；出题人用不同的图案代表不同符号，并且每两个符号帧之间插入一个固定分隔帧（如纯黑帧）。
- 相同图案导出的 PNG 像素完全一致，MD5 必然相同；因此无需理解图案含义，只要对每帧求 MD5 建立“哈希 → 符号”映射即可解码。
- 为什么成立：符号集有限（摩斯只需三种：点、划、空格），用内容哈希做等价类划分天然稳定，能消除帧编号、时间等干扰。
- 映射方向可能需要试错：先用前几帧解码出已知字母（如 `B` = `-...`）验证哪个哈希对应 `-`、哪个对应 `.`。

## 触发条件

- 附件是帧数较多的 GIF，肉眼可见几种重复图案，且夹杂规律出现的纯黑/分隔帧。
- 拆分出的帧数适中（数百级），可用 MD5 批量分类。
- 符号数少、可枚举，典型为摩斯、二进制或 DNA。

## 利用步骤

1. 用随波逐流/GIF 拆分工具把 GIF 拆成 `0.png … N-1.png`。
2. 遍历所有帧计算 MD5，统计不同哈希的数量与出现规律（纯黑帧通常单独一类且规律出现）。
3. 选前几帧按候选映射解码，验证出可读字母后确定映射表（如某哈希→`-`、某哈希→`.`、某哈希→空格、纯黑帧→跳过）。
4. 按帧序输出符号串，注意去掉分隔帧。
5. 用 CyberChef 的 From Morse Code 解码（Letter delimiter 选 Space，Word delimiter 按题目约定，通常为换行）。

## PoC

原文分类脚本（通用化，MD5 表按实际帧统计替换）：

```python
import hashlib, os

md5_mapping = {
    '<hash_of_dash_frames>': '-',
    '<hash_of_dot_frames>': '.',
    '<hash_of_space_frames>': ' ',
    '<hash_of_black_frames>': None,   # 分隔帧，跳过
}

result = []
folder = 'gifframe'
for i in range(258):
    path = os.path.join(folder, f'{i}.png')
    if os.path.exists(path):
        h = hashlib.md5(open(path, 'rb').read()).hexdigest().upper()
        v = md5_mapping.get(h)
        if v is not None:
            result.append(v)
print(''.join(result))
```

## 变体与关联

- 符号映射可能反色或顺序相反，先解前缀验证；分隔帧可能不是黑色而是另一种图案。
- 相同思路可用于帧序列的二进制/四进制符号流（如两种图案 → 0/1）。
- 与“GIF 帧时长 ASCII 隐写”“GIF 帧批量扫二维码”卡不同：本例利用帧内容哈希分类，而非时长或图像本身的信息。

## 检测与防御

- CTF 杂项题，无防御面；识别要点是“帧数多 + 少量重复图案 + 规律分隔帧”。
- 此类帧序列同样可用于隐蔽信道，检测时关注帧间内容重复度与均匀分隔规律。
