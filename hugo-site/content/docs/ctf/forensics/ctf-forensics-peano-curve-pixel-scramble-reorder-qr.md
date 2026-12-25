---
id: ctf-forensics-peano-curve-pixel-scramble-reorder-qr
title: 皮亚诺分形曲线像素置乱还原：按 peano(n) 遍历坐标重排 3^n×3^n 图片，去块噪声 + 旋转二值化恢复二维码
type: scenario
domain: ctf
path: ctf/forensics
technique: peano-curve-pixel-permutation-inverse-qr
tags:
- ctf
- forensics
- stego
- image
- peano
- space-filling-curve
- pixel-permutation
- qr
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1136
  verified_at: '2026-12-13T08:58:42+08:00'
  notes: 已对照全文与7张图片逐张核对：图03-05为流量题目录扫描/POST筛选/multipart filename=hacker.php（与卡片无关，合并跳过处理合理），图06为729x729红蓝块状置乱图，图07为还原后可扫二维码。卡片peano递归生成序与原文脚本8次extend逐项一致（循环写法等价）、3x3块中心回填去噪、i%w/i//w逆映射与h-1-y翻转、rot90两次180度旋转、R通道0映射黑白均与原文一致；尺寸3^n判据、加密方向互逆与8种朝向枚举的边界说明合理。标题别名正文无比赛名与source字段，出处仅留在staging notes；赛题无组件版本未填affected_versions正确；与原spiral-pixel-scramble卡仅related，无duplicate；confidence=high合理（原文完整脚本加还原二维码截图）
url: /docs/ctf/forensics/ctf-forensics-peano-curve-pixel-scramble-reorder-qr/
draft: false
kb_aliases:
- 皮亚诺曲线置乱
- Peano 分形曲线图片加密
- 空间填充曲线置乱还原
- 729x729 图片还原
- 块状旋转纹理还原
- peano(6) 坐标重排
---

## 一句话结论

当图片是 `3^n × 3^n` 正方形（如 729=3^6）、内容呈红蓝块状且块组围绕中心递归旋转的纹理时，通常是用皮亚诺（Peano）空间填充曲线的遍历顺序做了像素置乱：按同一递归规则生成 `peano(n)` 的全部 `9^n` 个坐标，把密图像素按该顺序读出、按行优先写回，即可还原原图；若还有黑色噪点，先用 3×3 块中心像素填块去噪，最后旋转到正确方向并二值化即可得到可扫描的二维码。

## 原理

- **置乱与逆置乱**：加密把原图按行优先顺序的像素依次放到皮亚诺曲线遍历到的坐标上（或反之），像素集合只是被确定性置换，信息不丢失；解密只需生成同样的遍历坐标序列并按相反映射写回。
- **为什么是 3^n 网格**：皮亚诺曲线在每一层把正方形分成 3×3 个子格并按固定规则（含旋转/反射）串接上一层的 3^(n-1) 曲线，最终覆盖 3^n×3^n 个像素。729=3^6 是典型信号；`peano(n)` 的递归实现把上一层的路径复制 9 份（首份原样 + 8 份按相对位移/翻转扩展），在第 n 层恰好得到 `9^n` 个坐标。
- **逆映射写法**：`for i,(x,y) in enumerate(order): out[i % width, i // width] = enc[x, height-1-y]`，即把第 i 个曲线坐标处的像素放到行优先第 i 个位置；`height-1-y` 的 y 翻转对应加密时的坐标方向约定。顺序/翻转方向与加密端不一致时，还原图会呈旋转/镜像，可枚举 8 种朝向确认。
- **块状纹理与去噪**：置乱后相邻像素来自原图不同区域，放大看是 3×3（或更大 3^k）块；题目若在块边界/块内加了黑色污点噪声，用块中心像素回填整个块（脚本中 `for i in range(1,w,3): for j in range(1,h,3): 用 (i,j) 填 3×3`）即可恢复块状基底，再做曲线重排。
- **后续识别**：还原图往往还需要旋转（脚本用两次 `np.rot90` 即 180°）和按 R 通道阈值黑白二值化，才能被二维码扫描器识别。

## 触发条件

- 图片宽高相等且为 3 的幂（3、9、27、81、243、729…），内容呈块状噪声/分形纹理、局部块组有旋转或镜像结构，常见于 Misc 图片隐写题。
- 置乱规则为公开的标准皮亚诺曲线（或其旋转/镜像变体），题目未改自定义遍历；若块大小为 3^k，重排前需按块粒度去噪/降采样。
- 有 Python/Pillow/numpy 环境按脚本还原；噪声与压缩损失不能大到破坏块中心像素。

## 利用步骤

1. 读图片尺寸：等于 `3^n`（如 729）时优先怀疑皮亚诺/希尔伯特等空间填充曲线置乱；观察是否有 3×3 块结构与围绕中心的递归旋转。
2. 去噪：按脚本对每个 3×3 块取中心像素（坐标 1 mod 3）回填 3×3，去掉块内黑色噪点。
3. 生成遍历序：`order = peano(6)`（`peano(0)=[[0,0]]`，每层复制上一层并做 9 份位移/翻转扩展），长度应为 729²。
4. 逆映射：`new_image[i % w, i // w] = img[order[i].x, h-1-order[i].y]`。
5. 朝向与二值化：枚举旋转 90/180/270 与镜像，按 R 通道是否 0 映射为黑白，扫码确认；不满意则检查 y 翻转约定或块步长。
6. 扫二维码或继续按 Misc 流程读 flag。

## PoC

```python
from PIL import Image
import numpy as np

def peano(n):
    if n == 0:
        return [[0, 0]]
    in_lst = peano(n - 1)
    lst = in_lst.copy()
    px, py = lst[-1]
    # 8 份相对上一层的位移/翻转扩展，共 9 份 -> 3^n x 3^n
    for dx, dy, sx, sy in [(0, 1, -1, 1), (0, 1, 1, 1), (1, 0, 1, -1), (0, -1, -1, -1),
                           (0, -1, 1, -1), (1, 0, 1, 1), (0, 1, -1, 1), (0, 1, 1, 1)]:
        px, py = lst[-1]
        lst.extend([px + dx + sx * i[0], py + dy + sy * i[1]] for i in in_lst)
    return lst

def fix(img):
    w, h = img.size
    out = img.copy()
    for i in range(1, w, 3):
        for j in range(1, h, 3):
            pixel = img.getpixel((i, j))
            for x in range(-1, 2):
                for y in range(-1, 2):
                    out.putpixel((i + x, j + y), pixel)
    return out

order = peano(6)                 # 729 x 729
img = fix(Image.open("1.png").convert("RGB"))
w, h = img.size
new = Image.new("RGB", (w, h))
for i, (x, y) in enumerate(order):
    new.putpixel((i % w, i // w), img.getpixel((x, h - 1 - y)))
new.save("new.png")

# 旋转 180° + 二值化（R 通道 0 -> 白，否则黑），得到二维码
arr = np.rot90(np.rot90(np.array(Image.open("new.png"))))
arr = np.where(arr[:, :, 0:1] == 0, 255, 0).repeat(3, axis=2).astype("uint8")
Image.fromarray(arr).save("new2.png")
```

（上为原文脚本的结构化重写；原文 `peano` 直接写了 8 次 extend，本处用循环等价表达。）

## 变体与关联

- **其它空间填充曲线**：希尔伯特曲线、摩尔曲线等同样可用「生成遍历序 + 逆映射」还原；尺寸为 2^n 时优先希尔伯特，3^n 时优先皮亚诺。库内 `ctf-forensics-arnold-cat-map-inverse-parameter-brute-force`（Arnold 猫脸矩阵置换）与 `ctf-forensics-spiral-pixel-scramble-blank-fill`（螺旋置乱）是同类确定性像素置换的其它变体。
- **加密方向**：若按「曲线序 -> 行优先」加密，则解密按「行优先 -> 曲线序」；还原结果是旋转/镜像图时枚举 8 种朝向，不要误判为脚本错误。
- **噪声变体**：有的题目叠加椒盐/块噪声，需先中值滤波或块中心回填；有损 JPEG 会破坏像素级置换，通常原题提供 PNG。
- **关联二维码处理**：还原后仍是二维码的，可接二维码识别/纠错流程；库内 `ctf-forensics-qr-4x4-tile-reorder` 为二维码分块重排的另一种还原。

## 检测与防御

- 此类为 CTF/隐写题目，不涉及运行系统；防御视角仅在于：图片加密若采用公开空间填充曲线而不加密钥/轮次，属于可逆置乱，无法提供保密性，需叠加密钥化置换或加密。
- 取证识别：尺寸 3^n/2^n 正方形、块状纹理、递归旋转结构、像素直方图不变，是曲线置乱题的高频特征。
