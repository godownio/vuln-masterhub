---
id: ctf-misc-jigsaw-tile-hash-similarity-reassemble
title: 拼图碎片还原：按原图等分切块，用精确哈希/差异哈希/全 RGB 相似度匹配每个碎片的原始位置
type: scenario
domain: ctf
path: ctf/misc
technique: jigsaw-tile-hash-similarity-reassemble
tags:
- ctf
- misc
- image
- jigsaw
- hash
- dhash
- phash
- rgb-similarity
- pil
- numpy
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1230
  verified_at: '2026-12-14T07:46:28+08:00'
  notes: 已对照原文全文与20张图核对；精确哈希/dhash/全RGB三档方案、网格参数与实测耗时一致；修正了dhash耗时对应的块数（19s为Middle级6400块而非25600块）；卡片不含赛事与战队名称及flag原文；未本地复现
url: /docs/ctf/misc/ctf-misc-jigsaw-tile-hash-similarity-reassemble/
draft: false
kb_aliases:
- 拼图题自动还原
- 碎片哈希匹配
- 差异哈希拼图
- dhash 拼图
- 全 RGB 比对拼图
- jigsaw reassembly
---

## 一句话结论

碎片被打乱的拼图题若给出原图且碎片与原图同源无损，可把原图按碎片尺寸切成 m×n 网格块，对每个碎片与原图块做相似度匹配——无干扰用精确像素哈希、有细干扰线/文本用差异哈希 dhash（或 ahash/phash）、干扰重且碎片极小时退化为全 RGB 逐点距离——取最相似块的坐标即为碎片原始位置，填回画布即自动还原出 secret。

## 原理

- 前提：碎片是原图块的平移拷贝（无损 PNG、同分辨率、无缩放），碎片尺寸 w×h 与画布网格 m×n 严格对应（如 2560×1600 底图配 32×20 碎片即 80×80=6400 块；16×10 碎片为 160×160=25600 块）。
- 精确哈希（无干扰）：同源块像素字节完全相同，MD5/像素元组哈希直接相等；对每个碎片查表即得其原坐标，复杂度 O(块数)，6400 块约 4 秒、25600 块约 13 秒（原文实测）。
- 差异哈希 dhash：把块缩为 9×8 灰度、比较相邻像素得 64bit 指纹，对局部细线/小文本干扰不敏感；按 Hamming 距离取最近块。ahash（均值哈希）、phash（DCT 低频）同族可选。原文 Middle 级在 100 条直线 + 100 条曲线 + 20 段文本干扰下仍还原出可读 secret。
- 全 RGB 比对：干扰线宽接近碎片高度、碎片只有 16×10 时哈希碰撞/误配升高，改为逐像素（或低采样点）RGB 距离和，取距离最小块；25600 碎片、160×160 网格约 104 秒（原文本地实测）。可先哈希粗筛候选再做 RGB 精比。
- 为什么成立：随机打乱只改变碎片位置、不改变内容；同源块在任何合理的相似度度量下都取得最小值，因此“每个碎片找最像的原图块”即可逆推置换。

## 触发条件

- misc 拼图题给出（或可推断）原图与打乱的碎片集合，碎片无损且与原图同源；
- 碎片尺寸/网格可由题目 Meta 给出，或从碎片尺寸与底图尺寸推断；
- secret（文字/图案）在还原后的整图上可读，用于验证匹配是否正确。

## 利用步骤

1. 由 Meta 或碎片尺寸确定 w×h 与 m×n（底图宽高分别除以碎片宽高）。
2. 将原图按网格切块并展平为一维块数组（numpy reshape/transpose 或 PIL crop）。
3. 按干扰程度选相似度：
   - 无干扰：精确像素哈希，直接查表；
   - 轻干扰（细线、小文本）：dhash/ahash/phash 的 Hamming 距离；
   - 重干扰/小碎片：全 RGB 距离（或低采样点 RGB 预比 + 全 RGB 精比）。
4. 每个碎片取最近的原图块作为其位置；为避免多个碎片抢同一块，可用全局分配（如匈牙利算法）或先到先得+次优回退。
5. 按坐标把碎片填回画布输出大图，目视确认 secret 清晰可读；不清晰则换度量/加采样点重跑。

## PoC

```python
from PIL import Image
import numpy as np, hashlib

# 1) 原图切块：底图 2560x1600，碎片 32x20 → 80x80 网格
src = np.array(Image.open('origin.png').convert('RGB'))
w, h = 32, 20
n, m = src.shape[0] // h, src.shape[1] // w
blocks = src.reshape(n, h, m, w, 3).transpose(0, 2, 1, 3, 4).reshape(n * m, h * w * 3)

# 2) 无干扰：精确哈希查表
table = {hashlib.md5(b.tobytes()).hexdigest(): i for i, b in enumerate(blocks)}
tile = np.array(Image.open('tile.png').convert('RGB')).reshape(-1)
pos = table[hashlib.md5(tile.tobytes()).hexdigest()]   # 碎片原始块序号

# 3) 轻干扰：dhash（9x8 灰度相邻比较，64bit）
def dhash(arr):
    g = np.array(Image.fromarray(arr.reshape(h, w, 3)).convert('L').resize((9, 8)))
    return (g[:, 1:] > g[:, :-1]).flatten()
bits = np.array([dhash(b) for b in blocks])
pos = int(((bits != dhash(tile.reshape(h, w, 3))).sum(axis=1)).argmin())  # Hamming 最小

# 4) 重干扰：全 RGB 距离
dist = ((blocks.astype(int) - tile.astype(int)) ** 2).sum(axis=1)
pos = int(dist.argmin())
```

```text
性能与选择（原文实测）：
- 6400 块精确哈希 ~4s；25600 块精确哈希 ~13s
- 6400 块 dhash 比对 ~19s（Middle 级轻干扰可还原）
- 25600 块全 RGB ~104s（重干扰/16x10 碎片）
- 更大规模可向量化/GPU（原文提到他人用 CUDA）
```

## 变体与关联

- 高配变体：不给原图或碎片转有损 JPEG 时，精确/感知哈希退化，需要边界模糊匹配、边缘连续性/局部特征（原文仅作设想，未验证）。
- 干扰变体：直线/曲线/文本干扰主要破坏局部像素，dhash 这类低频指纹更稳；干扰线宽接近碎片高度时只能全 RGB。
- 匹配变体：贪心最近块在重复纹理（纯色/渐变区）会冲突，可做全局最优分配；也可用块间边缘一致性做二次校验。
- 关联：已知映射的图块重排见 [[ctf-forensics-qr-4x4-tile-reorder]]；图像网格重建类见 [[ctf-misc-image-grid-pixel-subsample-reconstruct-hidden-image]]。
- 边界：碎片被缩放/旋转/重压缩、或底图与碎片来自不同渲染时，相似度匹配失效，需先做对齐/配准。

## 检测与防御

- 出题视角（提高难度）：加干扰线/曲线/文本、缩小碎片尺寸、增大碎片数量、去原图、转有损格式。
- 解题自检：先用精确哈希命中率判断干扰等级（全命中=无干扰）；还原图 secret 可读即匹配正确。
- 性能：numpy 向量化批量距离计算；先哈希粗筛再 RGB 精比；大规模可上 GPU。
