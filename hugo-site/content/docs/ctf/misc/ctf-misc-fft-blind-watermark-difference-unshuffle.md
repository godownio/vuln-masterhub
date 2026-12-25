---
id: ctf-misc-fft-blind-watermark-difference-unshuffle
title: 频域盲水印提取：原图与含水印图做二维 FFT 后复数谱相减除以 alpha 取实部，按 seed=高+宽 的随机置乱反演还原水印；单图可直接 fft2+fftshift 看幅值谱显字
type: scenario
domain: ctf
path: ctf/misc
technique: fft-blind-watermark-difference-unshuffle
tags:
- ctf
- misc
- stego
- image
- watermark
- fft
- blind-watermark
- frequency-domain
- opencv
- numpy
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1489
  verified_at: '2026-12-21T23:07:27+08:00'
  notes: 已对照原文全文核对 Part 5 频域盲水印：原文 decode.py 的参数（--original/--image/--result/--alpha，ALPHA=5）与函数体（ori_f=fft2(ori)、img_f=fft2(img)、watermark=(ori_f-img_f)/alpha 取 real、random.seed(height+width)、x=range(height/2)/y=range(width) 分别 shuffle、res[x[i]][y[j]]=watermark[i][j]、cv2.imwrite 质量 100）与卡片 PoC 一致（卡片已注明 Python2 range/shuffle 语义）；单图无需原图法为原文引用的 matlab fft2+fftshift 显示频谱代码，取对数归一化说明来自原文背景知识；原文自述需原图脚本与 matlab 无需原图两条路径均已覆盖。卡片不含原文提及的某 CTF 赛事名与 flag 字面量；ori.jpg/res.png 为原文示例文件名。dedup 仅命中自身，related ctf-misc-reversed-base64-binwalk-double-image-fft-watermark（bwm.py 默认 seed/alpha）触发/实现明显不同，--force 合理。无 affected_versions。未在本机运行脚本。
url: /docs/ctf/misc/ctf-misc-fft-blind-watermark-difference-unshuffle/
draft: false
kb_aliases:
- 频域盲水印
- 双图 FFT 盲水印
- FFT 差分水印解码
- 盲水印 decode.py
- 傅里叶变换盲水印
- fftshift 频谱显字
- 单图盲水印
---

## 一句话结论

给"原图 + 含水印图"两张图时，两图都做二维 FFT，用 `w = real((FFT(原图) - FFT(含水印图)) / alpha)` 得到频域里的水印残差，再按嵌入时的随机置乱规则（示例脚本 `random.seed(height+width)` 对半高×全宽区域做行/列洗牌）把残差反置乱回图像坐标，保存即为隐藏的水印图/文字；只有一张图时，直接对图做 `fft2` 再 `fftshift` 显示幅值谱，频域里叠加的文字水印即可肉眼读出，不需要原图。

## 原理

- **二维 DFT 把图像变成复频域**：`F = fft2(img)` 每个点的值都是复数，幅值 = |F|（频谱能量），相位 = angle(F)。频率对应灰度变化的强烈程度；`fftshift` 把零频移到中心（低频在中心、高频在外围）。
- **频域叠加盲水印**：嵌入端把（置乱后的）水印矩阵乘强度系数 alpha 叠加到载体图频谱上：`F(含密) = F(原) + alpha·置乱(水印)`，再逆变换回图像。叠加在频域、能量分散，视觉上看不出水印。解码时反向做差：`(F(原) - F(含密)) / alpha = -置乱(水印)`，取实部（水印为实数图）后按同样的置乱规则反演即得到原水印图。
- **示例脚本的置乱规则**：`random.seed(height + width)`；`x = range(height/2)`、`y = range(width)` 各自 `random.shuffle`；对 `i in range(height/2)`、`j in range(width)` 做 `res[x[i]][y[j]] = watermark[i][j]`——即水印只占频谱上半区（`height/2` 行 × `width` 列），行/列坐标被同一随机种子洗牌。解码必须用与嵌入完全一致的随机数实现（示例代码是 Python 2：`range` 返回列表可直接 shuffle、`height/2` 为整除）；换 Python 版本时需确认 `random.shuffle` 算法一致，否则反置乱对不上。
- **为什么频谱要取对数归一化**：频谱幅值可能远大于 255，直接当图像显示会全部饱和成白色；应取 log 并对 0~255 归一化后显示（原文提到这一现象）。示例里单图做法直接 `fftshift(fft2(img))` 显示频谱，实践中常用 `log(1 + abs(fftshift(fft2(gray))))` 归一化，频谱图上能看到文字水印——这就是"单图不需要原图"的根据。
- **双图 vs 单图**：双图差分能抵消载体内容、精确还原水印图；单图法依赖水印在频谱上的形状足够显眼（文字在幅值谱中表现为亮斑/字形），是近似观察。

## 触发条件

- 题目给两张图：原始载体图 + 嵌入盲水印后的图（常见于"原图可见 + 含水印图"组合），且尺寸一致。
- 或只给一张图，题面/提示指向频域盲水印、傅里叶变换。
- 双图法需与嵌入端一致的 alpha 与置乱方式（示例默认 alpha=5、seed=height+width）；单图法不依赖这些参数。

## 利用步骤

1. 识别：两图几乎无视觉差别，题面暗示盲水印/频域；或已提供 `decode.py --original <原图> --image <含密图> --result <输出>` 形式的脚本。
2. 双图解码：运行解码脚本（Python 3 下把 `range(height/2)` 改为 `list(range(height//2))`，并确认 `random.shuffle` 与生成端一致；原图由 Python 2 生成时优先用 Python 2 运行）。
3. 查看输出图（原实验直接显示水印文字），必要时调 alpha 或做对比度增强；读出文字即 flag。
4. 单图：对灰度图做 `fft2 → fftshift → log(|·|)` 并归一化显示，从频谱图直接读水印文字。
5. 若输出反色或对比度低，可再反色/归一化查看。

## PoC

```python
# 双图 FFT 盲水印解码（示例 decode.py 逻辑，Python 2 环境）
import cv2, numpy as np, random

ALPHA = 5
ori = cv2.imread('ori.jpg')
img = cv2.imread('res.png')
ori_f = np.fft.fft2(ori)
img_f = np.fft.fft2(img)
h, w = ori.shape[0], ori.shape[1]
watermark = np.real((ori_f - img_f) / ALPHA)
res = np.zeros(watermark.shape)
random.seed(h + w)
x = list(range(h // 2)); y = list(range(w))
random.shuffle(x); random.shuffle(y)
for i in range(h // 2):
    for j in range(w):
        res[x[i]][y[j]] = watermark[i][j]
cv2.imwrite('watermark.png', res, [int(cv2.IMWRITE_JPEG_QUALITY), 100])
```

```python
# 单图频域幅度谱直读（无需原图）
import cv2, numpy as np
g = cv2.imread('res.png', 0).astype(np.float64)
spec = np.abs(np.fft.fftshift(np.fft.fft2(g)))
spec = np.log(1 + spec)
spec = (255 * (spec - spec.min()) / (spec.max() - spec.min())).astype(np.uint8)
cv2.imwrite('spectrum.png', spec)
```

## 变体与关联

- 变体：空域（LSB）盲水印；DCT/DWT 域水印；bwm.py 等现成工具的双图盲水印（种子/alpha 由脚本参数给定，如 `--seed`/`--alpha`/`--oldseed`）。
- 关联：[[ctf-misc-reversed-base64-binwalk-double-image-fft-watermark]]（bwm.py 双图 FFT 盲水印，seed=20160930、alpha=3.0）；[[ctf-forensics-dwt-qim-gchannel-dct-svd-bchannel-dual-watermark]]（PNG 的 DWT-QIM/DCT-SVD 双水印差分提取）；[[ctf-forensics-video-frame-fft-magnitude-phase-recover]]（视频帧 FFT 幅度谱/相位谱恢复）；[[ctf-misc-low-frequency-image-downscale-blur-reveal]]（低频隐写）。
- 边界：示例脚本只置乱频谱上半区且依赖 Python 2 的 `range`/`shuffle`；换嵌入脚本、seed、alpha，或对图片做过重压缩/裁剪/旋转，都会让水印不可读；单图频谱法只在嵌入强度足够、显示归一化正确时可见。

## 检测与防御

- （CTF 型）看到"原图 + 相似图"先试双图 FFT 差分盲水印；只有一张图且与频率相关时直接看 fftshift 频谱图。
- 防御视角：盲水印是版权追踪手段；传播中对图片做有损重压缩、缩放/裁剪、截屏或旋转等操作可削弱水印；水印密钥（alpha、置乱种子/算法）应保密，或换用更鲁棒的 DWT/DCT-SVD 水印。
- 取证时保留原始图片（或最接近原始的文件），避免二次压缩。
