---
id: ctf-forensics-js-watermark-qr-rgb-span-bmp-reconstruct
title: JS 水印把 flag 编码成 29×29 二维码（841 = 29² 个 bool）：浏览器按 span 的 getBoundingClientRect 坐标裁 bmp 读每个字母的 RGB (a,b,c) 位拼回二维码，4 组候选取 OR 后 zxing 解码
type: scenario
domain: ctf
path: ctf/forensics
technique: js-watermark-qr-rgb-span-bmp-reconstruct
tags:
- ctf
- forensics
- qr
- watermark
- javascript
- deobfuscation
- bmp
- rgb
- zxing
- pil
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1321
  verified_at: '2026-12-16T13:38:01+08:00'
  notes: 已对照原文核对：841=29² 二维码布尔数组、字母 RGB=3 个 bool、span getBoundingClientRect 裁 bmp 读色（偏移 y_off=-85/x_off=-238）、4 组候选 OR + zxing 解码与原文一致；修正一处表述；未复测。
url: /docs/ctf/forensics/ctf-forensics-js-watermark-qr-rgb-span-bmp-reconstruct/
draft: false
kb_aliases:
- watermark 题解
- 水印二维码 RGB 还原
- span RGB 读二维码
- getBoundingClientRect 裁图读色
- 841 bool 二维码
---

## 一句话结论

一道 misc 题（watermark）：页面 HTML 里的 JS 把 flag 编码成一个 841（=29²）个 bool 的数组（反混淆后是生成二维码的脚本：`arr = A.B.E(A.C.D(flag)).F()`，二维码每个色块颜色转 0/1 数组），再对每个 class=watermark 的 div 用 SVG 逐字符上色显示——每个英文字母的 RGB 三通道就是数组里依序的三个 bool（0/1），非字母为 (0,0,0)。给的两张 bmp 就是渲染结果：用浏览器把每个字母 span 的 `getBoundingClientRect()` 坐标与文字导出，校正与 bmp 的偏移后逐字母裁图取“存在黑色像素时的颜色”得到 0/1 串，拼回 29×29 二维码图，zxing 解码即 flag（小字母如 i/l/I 可能丢 1，生成 4 组候选按位 OR）。

## 原理

- **编码原理**（原文读 HTML 理出）：
  1. 页面 JS 把 flag 编码为 841 个 bool 的 Array（841=29² → 二维码 29×29 模块）；执行 `arr = A.B.E(A.C.D("flag 占位")).F()` 输出 `arr` 每 29 个 1/0 换行即二维码位图。
  2. 对每个 class 为 `watermark` 的 div：把文本拆成字符，每个英文字母的颜色 = 从数组依序取三个 bool (a,b,c) 组成的 RGB（各 0 或 1）；其它字符 RGB=(0,0,0)。改色后塞进 SVG/span 替换 div 文本。
  3. 所以页面上每个字母颜色就是二维码位的“载体”；给出的 1.bmp/2.bmp 是页面渲染截屏。
- **反混淆**：841=29²、脚本里的字符串常量可 Google 到是二维码生成库 → 确认编码是 QR。
- **取坐标**：改 HTML 的 JS，让 span 直接放进 div（把 SVG 渲染绕开或用简化 DOM 版），微调 font-family/font-size/weight 使得页面排版与 bmp 一致；再用 `document.getElementsByTagName('span')` 遍历（原文 `i <= 2068`），对 `a-z/A-Z` 的 span 取 `getBoundingClientRect()`，push `[innerText, top, left, bottom, right]` 后 `JSON.stringify` 导出。
- **对 bmp 裁图读色**：画图打开 1.bmp 对照第一个 span 位置得偏移（原文 `y_off=-85, x_off=-238, y_begin=85, x_begin=88, mp=1`）；PIL 逐 span 裁 `img.crop((x_off+x_begin+left, y_off+y_begin+top, x_off+x_begin+right, y_off+y_begin+bottom))`，扫描裁图内有无三通道都 ≤1 的像素（文字颜色的 RGB 分量本身各为 0 或 1，`<=1` 即命中；未命中则保持默认 (0,0,0)），把该像素颜色按位写成 `str(r)+str(g)+str(b)` 追加到 `bin` 文件（等价每个字母三位的 0/1 流）；统计 `hit` 对照总量确认裁剪基本命中。
- **拼二维码**：把 `bin` 的 0/1 逐 841 一组按 `real[i*29+j]` 散成 29×29，画成 290×290（每模块 10px）图，用 zxing 的 `BarCodeReader` 解码。由于 `i`、`l`、`I` 等字符点阵太小可能携带的 RGB 位丢失（会有 1 没读出来，但一般 0 不会被读成 1），生成 4 组候选逐位 OR 合并成最终二维码再解。
- 原文解出 flag：`flag{c4ca4238a0b923820dcc509a6275849b}`（内容为 md5 形态）。

## 触发条件

- 题面给出带 watermark JS 的 HTML 与对应渲染截图（bmp）；能本地用浏览器运行页面（拿 span 坐标）。
- 每个字符颜色编码的信息可被读回（截图无压缩失真，或可从页面 DOM/SVG 直接读）。

## 利用步骤

1. 读 HTML/JS：确认二维码编码（841=29²）、颜色来源（每字母 RGB = 3 个 bool）、非字母为黑。
2. 反混淆并验证：执行 `arr = A.B.E(A.C.D("flag{...}")).F()` 打印 29×29 点阵确认是二维码。
3. 改页面 JS 让 span 直接显示（省去 SVG），调 font 使排版与 bmp 一致；导出所有字母 span 的 `[text, top, left, bottom, right]`（JSON）。
4. PIL 打开 1.bmp，对每个 span 按校正偏移裁图并扫描像素得 RGB（0/1），按字母顺序写 `bin` 文件；用 `test.bmp` 观察裁剪位置是否对齐。
5. 把 `bin` 以 841 为一组分 4 组构造 29×29 二维码图，逐位 OR；zxing（`zxing.BarCodeReader().decode(...)`）解码得到 flag。
6. 也顺便注意“题目更新后去掉了 step”的说明——少了一次/两次重复取色步骤。

## PoC

```python
# 从 bmp 裁每个 span 字符读 RGB 位
from PIL import Image
arr = json.loads(open('p1.json').read())
y_off, x_off, y_begin, x_begin = -85, -238, 85, 88
img = Image.open("1.bmp"); f = open("bin", "w")
for e in arr:                                     # e = [text, top, left, bottom, right]
    img2 = img.crop((int(x_off+x_begin+e[2]), int(y_off+y_begin+e[1]),
                     int(x_off+x_begin+e[4]), int(y_off+y_begin+e[3])))
    ia = img2.load(); rec = (0,0,0); flag = False
    for x in range(img2.size[0]):
        for y in range(img2.size[1]):
            if ia[x,y][0] <= 1 and ia[x,y][1] <= 1 and ia[x,y][2] <= 1:
                rec = ia[x,y]; flag = True
    f.write(str(rec[0]) + str(rec[1]) + str(rec[2]))
f.close()

# 重组 29x29 二维码并 zxing 解码
import zxing
black = Image.new('RGB', (10,10), (0,0,0)); white = Image.new('RGB', (10,10), (255,255,255))
real = ['0'] * 841
arr = open("bin").read()
def gen(n):
    for i in range(29):
        for j in range(29):
            if arr[n + i*29 + j] == '1': real[i*29 + j] = '1'
def run(n):
    result = Image.new('RGB', (290,290), (255,255,255))
    for i in range(29):
        for j in range(29):
            result.paste(black if real[n + i*29 + j] == '1' else white, (i*10, j*10))
    result.save('qrcode.png')
for i in range(0, 841*4, 841): gen(i)
run(0)
print(zxing.BarCodeReader().decode("qrcode.png"))
```

说明：PoC 按原文脚本整理（偏移量为原文实测值）；原文在真实题上解出 flag，本会话未复测。

## 变体与关联

- 关联：[[ctf-forensics-barcode-png-multichannel-qr-row-rebuild]]、[[ctf-forensics-coordinate-points-replot-qr-image]]（坐标点重绘二维码类）、[[ctf-forensics-1bpp-qr-row-shift-frame-recovery]]。
- 变体：字符颜色可编码为 RGB 的 3 位、也可用透明度/字体大小等；信息缺失位（小字母）用多组取 OR 或纠错恢复；也可直接读 SVG 的 fill 值而不需要截图。

## 检测与防御

- 防御/出题：水印方案把敏感信息编码进字符颜色并渲染截图会泄露；若只靠视觉不可见/难读并非安全，需真正加密。
- 分析：先数数组长度判二维码尺寸；字母丢失位用多数表决/多候选 OR；注意坐标偏移与镜像。
