---
id: ctf-misc-image-tolerance-compare-stego-reveal
title: 双图容差比较隐写：两张肉眼相同的图片用图片比对软件的容差（tolerance）模式，从低容差逐步调高让差异区域显现，读出隐藏内容
type: scenario
domain: ctf
path: ctf/misc
technique: image-compare-tolerance-diff-reveal
tags:
- ctf
- misc
- stego
- image
- compare
- tolerance
- diff
- image-diff
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1489
  verified_at: '2026-12-21T23:07:30+08:00'
  notes: 已对照原文全文核对 Part 6 图片容差隐写：容差 0~255 定义、原文实验用支持容差/范围/混合模式的图片比对软件（商业产品名已泛化为图片比对软件未入卡）、导入两张示例图、选图片比较、慢慢修改容差过程中得到 flag、思考题提及 Stegsolve 也有图片比较功能，均与卡片一致；卡片从低容差逐步调高与阈值以上差异显现的方向系按容差语义推演（原文只说慢慢修改容差，未写方向），PoC 为等效 PIL 逐像素差+阈值示例并已标注；confidence=medium 合理。卡片不含 CTF 比赛名、题目名与 flag 字面量。dedup 仅命中自身，related ctf-misc-two-image-grayscale-diff-binary-base64-file（灰度差编码比特流）等机制不同，--force 合理。无 affected_versions。未在本机复现。
url: /docs/ctf/misc/ctf-misc-image-tolerance-compare-stego-reveal/
draft: false
kb_aliases:
- 容差比较隐写
- 图片容差隐写
- 容差模式比对图片
- 双图比对找差异
- tolerance 图片比较
- 容差调参显隐写
---

## 一句话结论

当题目给两张外观几乎相同、肉眼看不出差别的图片时，用带"图片比较"功能的比对软件（支持容差/范围/混合等模式）载入两图并切到容差模式，从低容差慢慢调大：容差阈值以上的像素差被判为差异并高亮显示，隐藏的文字/图案（原文实验里为 flag）就会在比对视图中显现出来。

## 原理

- **容差（tolerance）**：图片比较按像素颜色差（0~255 范围）判定是否"相同"。容差为 0 时任何像素差异都算不同；容差调大后，差异小于阈值的像素视为相同。两张图整体一致、只有隐藏信息处有细微像素差，调容差可以把背景里的轻微噪声差和隐藏内容的差分离出来。
- **为什么肉眼看不到**：隐写只对像素做了很小的改动（或改动集中在局部），整图观感一致；只有比对软件按阈值把差异高亮成差异图（或遮蔽相同像素）时才可辨。
- **原文操作**：打开图片比对工具 → 选图片比较（picture compare）→ 导入两张图片 → 切换容差模式 → 在界面里慢慢修改容差 → 在容差调整过程中得到 flag。文章还提到同类功能在其它图片分析工具里也有（如 Stegsolve 自带图片比较，能否完成取决于其比较模式是否支持阈值调节）。
- **原文小结**：赛题若给出两张或多张相似图片，通常就是需要对图片内容进行比较（做差找不同）。

## 触发条件

- CTF 给出两张（或多张）外观一致的图片（常以 `_1`/`_2` 成对出现），尺寸相同。
- 题面提示"比较/比对/different"或明显是在"找不同"。
- 隐藏信息的像素差在肉眼不可辨范围内（细微颜色差或局部区域差）。

## 利用步骤

1. 打开支持图片比较的比对软件，选择图片比较功能。
2. 导入两张待比较图片，使用并排/差异视图。
3. 切到容差（tolerance）比较模式，从 0 开始慢慢调高容差，观察差异区域变化。
4. 某个容差阈值下隐藏内容显现（原文为 flag），读出提交。
5. 若该工具不适用，用 PIL/OpenCV 逐像素差分并阈值化达到等价效果（见 PoC），或试比对软件的混合/范围模式。

## PoC

原文为图形界面操作（无脚本）；下面是等效的"逐像素差 + 可调阈值"最小示例：

```python
from PIL import Image, ImageChops
a = Image.open('a.jpg').convert('RGB')
b = Image.open('b.jpg').convert('RGB')
diff = ImageChops.difference(a, b).convert('L')   # 逐像素绝对差
for tol in (1, 3, 5, 10, 20, 40):                  # 逐步调高容差
    mask = diff.point(lambda v, t=tol: 255 if v > t else 0)
    mask.save(f'diff_tol{tol}.png')                # 查看差异区域是否显现文字
```

## 变体与关联

- 变体：两图差异若为 0/1 灰度差，可进一步编码比特流（见两图灰度差卡）；若为局部像素级微差，容差比较可直接目视读取。
- 关联：[[ctf-misc-two-image-grayscale-diff-binary-base64-file]]（双图逐像素灰度差拼比特 → base64；其第一步同样用图片比对发现差异）；[[ctf-misc-low-frequency-image-downscale-blur-reveal]]（缩小/模糊显隐）。
- 边界：JPEG 有损压缩本身带来块效应噪声，比较 JPEG 时更需逐级调容差；二次压缩可能抹掉细微差异。原文只演示了"调容差得到 flag"，未给出隐藏信息的具体编码形式。

## 检测与防御

- （CTF 型）遇到成对相似图片先做图片比较并逐级调容差；没有合适工具就用脚本按阈值生成差分图。
- 防御视角：对图片做有损重压缩/统一重生成可消除细微像素差隐写；检测上可对同源图片做逐像素差分与直方图统计异常分析。
