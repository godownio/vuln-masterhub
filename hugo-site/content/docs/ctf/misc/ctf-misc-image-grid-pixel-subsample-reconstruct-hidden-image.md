---
id: ctf-misc-image-grid-pixel-subsample-reconstruct-hidden-image
title: 图像固定网格像素采样：按偏移与步长隔点取值重建被点阵隐藏的小图
type: scenario
domain: ctf
path: ctf/misc
technique: image-grid-pixel-subsample-reconstruct
tags:
- ctf
- misc
- image
- stego
- pixel-sampling
- grid
- pil
- opencv
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1105
  verified_at: '2026-12-13T02:20:06+08:00'
  notes: 已对照原文全文与15图核对：img10 PS 信息面板 X:5 Y:5 与规则彩色点阵、Get_Pixels.py -p 5x5+1915x1075 -n 10x10 与 PIL 5,5 步长10 采样脚本、img11/12 还原出 jinggubang 密码图与载体图均与卡一致；后续 VeraCrypt 与像素密码链按既有卡跳过成立；无比赛名与来源字段
url: /docs/ctf/misc/ctf-misc-image-grid-pixel-subsample-reconstruct-hidden-image/
draft: false
kb_aliases:
- 网格像素采样
- 隔点取值还原
- 像素点阵隐写
- Get_Pixels 提取
- pixel grid subsample stego
- 按步长采样图像
---

## 一句话结论

当一张正常图片里散布着规则的细小彩色噪点时，隐藏信息可能是“按固定网格采样的像素”：每 10×10 像素只取 (5+10i, 5+10j) 位置的那个像素，把取到的像素按行列写进一张 (宽/10)×(高/10) 的新图，就能还原出被稀释进大图的小图（示例还原出一行密码文字）；偏移量与步长可用看图工具的光标坐标信息或对噪点周期性的统计确定。

## 原理

- **点阵稀释**：把一张小图（如呈现口令文字的图）的每个像素按整数倍步长放大间隔，平铺到一张大图的网格点上，其余位置填充暗色/纹理；肉眼看到的是“均匀噪点/星光背景”，小图信息被稀释在低密度像素中，按正常缩放查看会因插值而模糊难辨。
- **采样即重建**：只要采样位置与嵌入网格对齐（同一偏移、同一步长），最近邻取点就是无损逆变换——`img[y0::step, x0::step]` 一行即可还原；若偏移差一个像素，会取到相邻的噪声点，图像会呈现错位/噪点，可据此校正偏移。
- **参数来源**：看图工具（PS 等）把鼠标移到网格点上会显示坐标（如 X:5 Y:5）与 RGB 值；也可对整图做自相关/频谱分析找周期；题目常给参数形式 `-p 左上x左上y+右下x右下y -n 步长x步长y`。
- **与其它图像隐写的区别**：低频缩图（[[ctf-misc-low-frequency-image-downscale-blur-reveal]]）靠整体缩小/模糊让低频图案浮现；光栅隔列（[[ctf-misc-raster-grating-column-stride-extract]]）处理横向拉伸的列条纹；本卡是二维网格上的稀疏采样重建，需要同时确定 x/y 偏移与步长。
- **为什么常见**：放大后的载体图体积大、像素分布看似随机，常规 binwalk/strings/LSB 分析不会命中；但网格的周期性在像素统计上暴露无遗，一旦怀疑方向正确即可无损还原。

## 触发条件

- 大尺寸图片中出现规则间隔的彩色小点（黑色/暗色底上的亮点阵列），肉眼可见周期性；
- 噪点间隔一致（步长 N），且存在稳定偏移（x0,y0）；
- 题目提示图片/坐标/像素/网格；可能附带坐标区间（裁剪范围）减少搜索空间；
- 隐藏图像是文字/二维码等对比明显的图案（低分辨率也可读）。

## 利用步骤

1. 目视确认像素阵列，估一个步长与偏移（如 10×10、偏移 5,5）；用看图工具读坐标验证。
2. 按参数重建：裁剪给定矩形范围，`new_img[y//step, x//step] = img[y, x]`（x,y 从偏移开始按步长递增）。
3. 检查输出图是否出现可读文字/图案；若整图噪声，尝试 (x0,y0) 在 0..step-1 内穷举、x/y 步长互换、行列顺序互换。
4. 读取重建图中的口令/提示，进入下一步（解压/解密）。
5. 若像素非整数坐标（缩放过的图），先按原始分辨率处理或对采样相位做微调。

## PoC

```python
from PIL import Image
import numpy as np

img = Image.open('carrier.png').convert('RGB')
step = 10
x0 = y0 = 5
crop = np.array(img)
sampled = crop[y0::step, x0::step]        # 二维网格采样（numpy 一行完成）
Image.fromarray(sampled).save('hidden.png')

# 不带 numpy 的等价写法
src = Image.open('carrier.png').convert('RGB')
w, h = src.size
dst = Image.new(src.mode, (len(range(x0, w, step)), len(range(y0, h, step))))
for yy, y in enumerate(range(y0, h, step)):
    for xx, x in enumerate(range(x0, w, step)):
        dst.putpixel((xx, yy), src.getpixel((x, y)))
dst.save('hidden_pil.png')
```

```text
参数猜测：
- 步长：观察相邻亮点间距（可用列/行像素亮度求自相关）
- 偏移：把候选偏移 0..step-1 全部试一遍，选输出最清晰/对比度最高的一组
- 通道：R/G/B/亮度都可作为采样内容，也可只取某一通道拼图
```

## 变体与关联

- **采样变体**：点采样可换成块平均（每格取均值）、块内最大值；网格可旋转/斜切（条带交错）；颜色可映射为 0/1 后再拼字节流。
- **相邻手法**：列步长抽取见 [[ctf-misc-raster-grating-column-stride-extract]]；整体缩小/模糊看低频图见 [[ctf-misc-low-frequency-image-downscale-blur-reveal]]；逐帧单像素（视频）见 [[ctf-forensics-video-single-pixel-channel-extraction]]。
- **后续链**：还原图通常是口令（如用于加密压缩包/加密卷），与 [[ctf-misc-multi-file-byte-interleave-zip-crc32-preimage-password]] 一类口令题常组合出现。
- **边界**：有损压缩（JPEG）会破坏网格点颜色，多用 PNG；载体缩放/裁剪后偏移变化，需重新搜索相位。

## 检测与防御

- **识别**：对图片做行/列亮度自相关、FFT 或差分，检测固定周期亮点网格；观察暗背景上规则分布的彩色像素。
- **提取**：穷举步长与偏移重建候选图，用可读性/对比度/文字检出自评选择最佳结果。
- **防御/取证**：对图片统一重采样/加噪/重编码可破坏网格相位；关键场景用「原图重绘」而非像素级嵌入；保留原始附件避免查看器缩放。
