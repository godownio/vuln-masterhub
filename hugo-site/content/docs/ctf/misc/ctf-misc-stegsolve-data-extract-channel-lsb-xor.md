---
id: ctf-misc-stegsolve-data-extract-channel-lsb-xor
title: StegSolve Data Extract 逐通道抽取 bit 0 位平面（LSB）并做通道间 XOR：Alpha 与 Green 的 0 通道异或结果里浮现明文 flag
type: scenario
domain: ctf
path: ctf/misc
technique: stegsolve-data-extract-channel-lsb-xor-combine
tags:
- ctf
- misc
- stego
- lsb
- stegsolve
- bit-plane
- xor
- alpha-channel
- png
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1441
  verified_at: '2026-12-20T21:40:34+08:00'
  notes: 已对照原文全文与图 14-18 核对：StegSolve 打开高熵噪点 PNG；图16 Data Extract 对话框（Bit Planes/Order settings）；图17 勾 Red 0 位后 Extract Preview 只显示 0 与点，原文称据此发现 LSB 隐写；分别另存 alpha/green/blue 0 通道后 XOR，图18 StegSolve 'XOR' 窗口显示明文答案串。已按本篇匿名化要求去除题面描述引文与 flag 花括号写法字样。未验证点：未取原附件复跑；'Red 0 通道为全 0 占位' 系对图17 0/. 预览的解读；PIL 脚本为等效写法未在本题附件上实测。
url: /docs/ctf/misc/ctf-misc-stegsolve-data-extract-channel-lsb-xor/
draft: false
kb_aliases:
- StegSolve Data Extract
- LSB 0 通道异或
- Alpha Green 通道 XOR 隐写
- StegSolve Image Combiner XOR
- bit plane 0 抽取
- 多通道 LSB 异或隐写
---

## 一句话结论

一张外观只是彩色噪点的 PNG：用 StegSolve 打开 → Analyse → Data Extract，把各通道的 Bit Plane 0（LSB）单独抽出来（原文先勾 Red 0 通道，预览里只有 `0`/`.`，确认信息藏在 LSB）；再分别把 Alpha、Green、Blue 的 0 通道 Save 成图，用 StegSolve 的 Image Combiner（XOR）或脚本逐像素异或——在 Alpha ⊕ Green 的 0 通道结果里直接显示明文 flag（Red 通道的 0 通道只是全 0 占位）。

## 原理

- **LSB 隐写**：信息藏在每个像素各通道的最低有效位（bit plane 0），对原图观感几乎无影响，整图看起来像彩色随机噪点；普通查看器看不到。
- **StegSolve Data Extract**：`Analyse → Data Extract` 可按 `Alpha/Red/Green/Blue × Bit 0..7` 勾选位平面（Extract By Row/Column、Bit Order MSB/LSB First、Bit Plane Order RGB/RGBA 等），Preview 显示拼出的位流（原文勾 Red 的 0 号位预览出一片 `0` 和 `.`，确认是 LSB 隐写且该通道为占位）；Save Bin/Save Text 可把选中的位平面存成文件或位图。
- **为什么要通道间 XOR**：隐藏的文字被拆到两个通道的 bit 0 上（例如 A0 = 文字比特 ⊕ G0），单看任一通道只是噪声；把两个通道的 0 通道位平面逐像素异或，相同的噪声位相消，文字位显现——原文分别另存 alpha、green、blue 的 0 通道后做 XOR，在 alpha 与 green 的异或结果中得到 flag。
- **操作路径（StegSolve）**：分别对 Alpha 0、Green 0、Blue 0 各做一次 Data Extract 并 Save（或 Save Bin）；`Analyse → Image Combiner` 选两张导出的位平面图、方式 XOR，得到结果图；也可用 PIL 对原图直接按通道取 `&1` 后异或。
- **原文现象**：Image Combiner（XOR）窗口标题下直接显示明文答案串（原文题解完成于此）。

## 触发条件

- 题目给一张 PNG（含 Alpha 通道）外观为高熵随机噪点，题面通常只提示这是一张奇怪的图片（隐写题）；
- 存在 LSB 隐写，且需要多通道组合（XOR/差）才能还原；
- 工具环境：StegSolve（或 PIL/任意图像库）。

## 利用步骤

1. StegSolve 打开图片，翻看各通道视图（Red/Green/Blue/Alpha）与 Normal 视图：全是噪点 → 怀疑 LSB 隐写。
2. `Analyse → Data Extract`，先只勾 Red 的 0 号位预览：看到纯 `0`/`.`（全 0 占位）→ 确认 Byte 0 位平面是 LSB 隐写层，换 Green/Blue/Alpha 的 0 号位再预览。
3. 对 Alpha 0、Green 0、Blue 0 分别勾选（只留该通道 bit 0），点 Save Text/Save Bin（或把 Extract Preview 另存位图）导出三个 0 通道位平面文件。
4. `Analyse → Image Combiner` 选两个导出的位平面文件，组合方式 XOR（或自己写脚本按像素 `(a&1)^(g&1)` 生成 1-bit 图）。
5. 在 Alpha ⊕ Green 的组合图里读出明文 flag；Blue 通道可作对照/占位。

## PoC

StegSolve 路径：`File → Open` → `Analyse → Data Extract`（勾 Alpha 0 / Green 0 等，Save）→ `Analyse → Image Combiner → XOR`。

等效脚本（PIL，直接对原图的位平面做通道异或）：

```python
from PIL import Image
im = Image.open('challenge.png').convert('RGBA')
w, h = im.size
px = im.load()
out = Image.new('1', (w, h))
po = out.load()
for y in range(h):
    for x in range(w):
        r, g, b, a = px[x, y]
        po[x, y] = (a & 1) ^ (g & 1)      # Alpha LSB ^ Green LSB
out.save('xor_alpha_green.png')           # 打开即见明文 flag
```

## 变体与关联

- 既有卡对照：[[ctf-misc-lsb-xor-stego-zero-buffer-keystream]]（工具把明文异或密钥流后写 R/G LSB，用全零缓冲反推密钥流；与本卡"两个通道 LSB 互异或"不同）；[[ctf-forensics-png-dct-qim-blue-channel-pyc-alpha-lsb]]（蓝通道 DCT-QIM 藏 pyc + alpha LSB 循环 XOR）；[[ctf-forensics-lsb-watermark-timestamp-aesctr-permutation]]（LSB 水印 + AES-CTR）。
- 变体：通道组合不一定是 XOR，也可能是 AND/OR/ADD/SUB（StegSolve Image Combiner 均支持）；也可能藏在不同位平面（bit 1/2…）。
- 边界：若隐写是顺序写入的比特流（非图像分布），直接 Data Extract 看文本即可，不必异或。

## 检测与防御

- CTF 题型技巧；防御上：LSB 隐写可被位平面分析/卡方检验/RS 分析发现，敏感信息不宜只做 LSB 隐藏，应配合加密。
- 检测：统计各 bit plane 的 0/1 分布与相邻位平面相关性异常；多通道位平面 XOR 组合后的高结构化图案。
