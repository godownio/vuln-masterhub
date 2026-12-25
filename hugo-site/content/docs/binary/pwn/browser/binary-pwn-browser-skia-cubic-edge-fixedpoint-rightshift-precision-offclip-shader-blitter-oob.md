---
id: binary-pwn-browser-skia-cubic-edge-fixedpoint-rightshift-precision-offclip-shader-blitter-oob
title: Skia 三次样条定点细分精度越界：SkCubicEdge 对负 D 的右移截断把 fCDx 从 -189 放大到 -190，64 段迭代后曲线坐标跌破 -0.5，crispEdges SVG 在 x=-1 渲染并借 linearGradient 选用 SkARGB32_Shader_Blitter 单行缓冲写入 width+1 像素致堆越界写
type: scenario
domain: binary
path: binary/pwn/browser
technique: skia-cubic-edge-fixedpoint-rightshift-precision-offclip-shader-blitter-oob
tags:
- binary
- pwn
- browser
- skia
- svg
- rendering
- fixed-point
- precision-error
- integer-shift
- oob-write
- heap-overflow
- shader-blitter
- firefox
- chrome
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1446
  verified_at: '2026-12-21T00:01:30+08:00'
  notes: 已对照原文及唯一配图核对：SkCubicEdge 负 D 右移 -64>>12=-1 致 fCDx=-190、64 段迭代第 35 点跌破 -0.484375、x>>=10 得 -32、crispEdges SVG 与 linearGradient→SkARGB32_Shader_Blitter 行缓冲 width+1 像素溢出；堆溢出结论引自原文所引漏洞报告 ASan 日志，未独立复现。
url: /docs/binary/pwn/browser/binary-pwn-browser-skia-cubic-edge-fixedpoint-rightshift-precision-offclip-shader-blitter-oob/
draft: false
kb_aliases:
- Skia 定点精度越界
- SkCubicEdge::setCubicWithoutUpdate 精度误差
- fCDx 负值右移向下取整误差
- SkFixed 转 SkFDot6 右移 10 位误差
- 三次贝塞尔细分坐标越出裁剪区
- SVG crispEdges 关闭抗锯齿触发精度漏洞
- SkARGB32_Shader_Blitter 行缓冲越界写
- linearGradient 着色器 blitter 溢出
- 曲线坐标 -0.5 以下渲染到 x=-1
---

## 一句话结论

Skia 把三次贝塞尔曲线细分并填充时（SkCubicEdge::setCubicWithoutUpdate），一阶导数 fCDx 的计算里对负的 D 做 `D >> 2*shift`，负数算术右移向 -∞ 取整（`-64 >> 12 = -1` 而非 0），把 fCDx 从正确的 -189.015 放大到 -190；按 64 段迭代后细分点 x 在第 35 点就跌破输入最小值 -0.484375，经 `x >>= 10` 转回 SkFDot6 得 -32（即 -0.5），再配合分数相乘误差技巧压到 -0.5 以下，Skia 便在裁剪区外 x=-1 处渲染；用关闭抗锯齿的 SVG（`shape-rendering="crispEdges"`）填充并把 fill 指到 linearGradient 着色器后走 SkARGB32_Shader_Blitter，整行 blitH 要向 width 像素的单行临时缓冲写入 width+1 像素，造成堆越界写。

## 原理

- **曲线离散化的定点表示**：Skia 填充路径时把二次/三次贝塞尔曲线（SkQuadraticEdge::setQuadraticWithoutUpdate、SkCubicEdge::setCubicWithoutUpdate）转成边对象再细分为线段。控制点坐标先转成 SkFDot6（6 位小数定点，1 单位 = 1/64 像素），按曲线长度取 shift/upShift（最大 6），左移后换算为 SkFixed（16.16 定点）的导数系数。
- **出错的计算**（原文摘出的 SkCubicEdge 片段，取 x 分量）：

```
SkFixed B = SkFDot6UpShift(3 * (x1 - x0), upShift);
SkFixed C = SkFDot6UpShift(3 * (x0 - x1 - x1 + x2), upShift);
SkFixed D = SkFDot6UpShift(x3 + 3 * (x1 - x2) - x0, upShift);

fCx     = SkFDot6ToFixed(x0);
fCDx    = B + (C >> shift) + (D >> 2*shift);    // biased by shift
fCDDx   = 2*C + (3*D >> (shift - 1));           // biased by 2*shift
fCDDDx  = 3*D >> (shift - 1);                   // biased by 2*shift
```

- **触发算例**：取 shift=upShift=6（最大），输入 x0=-30、x1=x2=x3=-31（SkFDot6，即 -0.46875 与 -0.484375），算得 B=-192、C=192、D=-64，fCx=-30720，fCDx=-190，fCDDx=378，fCDDDx=-6。
- **为什么错**：D=-64 是 SkFixed（实际值 -0.0009765625），右移 12 位本应只贡献 -0.015625（以原始定点为单位，结果应为 fCDx = -192 + 3 - 0.015625 = -189.015），但 C 语言负数算术右移向下取整，`-64 >> 12 = -1`，fCDx 变成 -190，绝对值被放大。
- **误差沿细分累加**：SkCubicEdge::updateCubic 按 `newx = oldx + (fCDx >> dshift)` 逐步推进线段端点。64 段（算法最大值）时 x 从 -30720（-0.46875）单调降到 -32037（-0.488846）：第 35 点 -31747（-0.484421）已小于输入最小值 -0.484375，之后越走越低。
- **转回 SkFDot6 时跨过 -0.5**：细分结果交给 SkEdge::updateLine 时 `x0 >>= 10; x1 >>= 10;` 从 SkFixed 转回 SkFDot6，-31747 >> 10 = -32，即 -0.5。以这个 -0.5 为起点再叠加「分数相乘时的精度误差」技巧（该系列前篇给出的方法，本篇只引用；即 [[binary-pwn-browser-skia-path-clip-rounding-sfixedmul-precision-oob-write]] 中的 SkFixedMul 负定点数乘积算术右移失真）即可让坐标严格小于 -0.5，Skia 最终在 x=-1 处渲染该路径。
- **像素落点**：位图像素按行连续分配。只越界 1 像素时，不同位置后果不同：y=-1 或 y=height 立即堆越界写；y=0 且 x=-1 堆下溢 1 像素；x=width 且 y=height-1 堆溢出 1 像素；y>0 且 x=-1 的像素"溢出"到上一行最后一列（本例即此类）；x=width 且 y<height-1 则溢出到下一行。100x100 的 SVG 渲染后右侧出现零星红色像素，就是上一行末列被写红的直接证据（原文认为 Firefox 更适合演示，因为 Skia 似乎一次绘制整个图像，而 Chrome 使用额外的平铺操作；两者都受影响）。
- **升级为堆内存破坏**：只溢出 1 个像素只是行间串像素。颜色带 shader 时 Skia 改用 SkARGB32_Shader_Blitter，它分配一个与单行图像等宽（width 像素）的临时行缓冲；SkARGB32_Shader_Blitter::blitH 若从 x=-1 画到 x=width-1（或从 0 画到 width），需向该缓冲写 width+1 个像素，而缓冲只容得下 width 个，于是堆缓冲区溢出（原文称所引漏洞报告中附有 ASan 日志）。
- **为什么必须 crispEdges**：该缺陷只在关闭抗锯齿的路径填充时出现；HTML canvas 无法关闭路径抗锯齿（imageSmoothingEnabled 只对绘制的图像有效），所以用 SVG 的 `shape-rendering="crispEdges"` 实现；fill 用 linearGradient 是为了把颜色路径导向 SkARGB32_Shader_Blitter（原文说 Chrome 与 Firefox 的 PoC 都含 linearGradient 元素正是为此）。
- **修复**：Skia 通过增大 kConservativeRoundBias 修复了这一组精度问题；原文提醒其他地方仍可能残留类似精度问题。

## 触发条件

- 目标使用存在该定点精度缺陷的 Skia 渲染路径（原文称 Chrome 与 Firefox 均受影响，复现演示用 Firefox；原文未给出版本号）。
- 用 SVG 路径填充并设置 `shape-rendering="crispEdges"` 关闭抗锯齿（canvas 路径做不到）。
- 曲线控制点 x 贴近 -0.5 但要先通过最初的路径级裁剪检查，且细分后的误差累积足以把坐标推过 -0.5。
- 要触发堆溢出（而非只是像素串行），fill 需要是着色器（如 linearGradient），才能走到 SkARGB32_Shader_Blitter 的临时行缓冲。

## 利用步骤

1. 构造一条贴左边界的三次贝塞尔曲线：x0=-0.46875，x1=x2=x3=-0.484375（SkFDot6 为 -30 与 -31），y 从 -0.484375 延伸到 100，保证曲线有足够长度让 y 方向细分误差累积（原文算例即 x0=-30、x1=x2=x3=-31、shift=upShift=6）。
2. 用 SVG `<path>` 绘制并填充该曲线，设 `shape-rendering="crispEdges"` 关闭抗锯齿。
3. 渲染该 SVG：细分点 x 跌破 -0.5，Skia 在 x=-1 处画像素，落在上一行末列（图像右侧出现红色像素）。
4. 把 fill 换成引用 linearGradient 的着色器，让 blit 走 SkARGB32_Shader_Blitter：整行从 x=-1 画到 x=width-1，向 width 像素的临时行缓冲写 width+1 像素，触发堆越界写。

## PoC

原文给出、可复现 x=-1 渲染的最小 SVG（100x100；右侧可见溢出到上一行末列的红色像素）：

```xml
<svg width="100" height="100" xmlns="http://www.w3.org/2000/svg">
<style>
body {
margin-top: 0px;
margin-right: 0px;
margin-bottom: 0px;
margin-left: 0px
}
</style>
<path d="M -0.46875 -0.484375 C -0.484375 -0.484375, -0.484375 -0.484375, -0.484375 100 L 1 100 L 1 -0.484375" fill="red" shape-rendering="crispEdges" />
</svg>
```

堆溢出变体：原文说 Chrome 与 Firefox 的 PoC 都带 linearGradient 元素，专门用于选中 SkARGB32_Shader_Blitter（原文未贴出该变体代码）。按此描述的最小改法是把 `fill="red"` 换成引用渐变（以下为示意，非原文）：

```xml
<svg width="100" height="100" xmlns="http://www.w3.org/2000/svg">
<defs>
<linearGradient id="g"><stop offset="0" stop-color="red"/><stop offset="1" stop-color="red"/></linearGradient>
</defs>
<path d="M -0.46875 -0.484375 C -0.484375 -0.484375, -0.484375 -0.484375, -0.484375 100 L 1 100 L 1 -0.484375" fill="url(#g)" shape-rendering="crispEdges" />
</svg>
```

## 变体与关联

- **浮点样条细分变体（不单独立卡）**：SkScan_Hairline 的 hair_quad（二次）、hair_cubic（三次）用浮点系数 fA..fD（fA = P3 + 3*(P1 - P2) - P0、fB = 3*(P2 - 2*P1 + P0)、fC = 3*(P1 - P0)、fD = P0）按 `p = ((A*t+B)*t+C)*t+D` 求点，最多 512 段。32767 像素画布下 p0=1.7490234375、p1=32765.9902343750、p2=p3=32766 的系数为 a=32764.222656、b=-98292.687500、c=98292.726562、d=1.749023，索引 509–511 处已越过 32766 的边界；但抗锯齿线要越界 1/64 像素才真正出界，且较新 Skia 在 SkBitmapDevice 上对大于 8191 的绘图区域切 8191x8191 图块（SkDrawTiler，为支持更大绘图表面而引入，非安全目的），把这条浮点路堵死，因此不单独立卡；在该平铺机制引入之前它可利用。
- **同系列姊妹卡（本篇所引用的「分数相乘误差」）**：[[binary-pwn-browser-skia-path-clip-rounding-sfixedmul-precision-oob-write]] 覆盖该系列前篇的两处误差——对象级裁剪取整 `round_down_to_int` 与 `SkScalarRoundToFDot6` 对 -0.499 结论相反，以及 SkFixedMul 负定点数乘积算术右移失真；本卡把坐标从 -0.5 再压到 -0.5 以下用的正是后者。两卡的分工：该卡是「裁剪取整不一致 + SkFixedMul → x=-1 单像素越界写」；本卡是「SkCubicEdge 定点细分右移截断 → 坐标跌到 -0.5 →（叠加 SkFixedMul）→ x=-1 → SkARGB32_Shader_Blitter 单行临时缓冲溢出」，根因（SkCubicEdge 导数计算 vs 裁剪取整）与最终 sink（着色器 blitter 行缓冲 width+1 vs 图像缓冲外单像素）均不同。
- **SwiftShader 浮点累加越界读**：[[binary-pwn-browser-swiftshader-texture-upscale-float-accumulation-oob-read]]（同一系列前篇的纹理放大采样坐标浮点累加误差 → 越界读）。
- **修复关联**：这一组 Skia 精度漏洞统一用增大 kConservativeRoundBias 修复。

## 检测与防御

- **修复**：增大 kConservativeRoundBias（该组漏洞的原修复方式）；安全敏感的坐标运算若必须用浮点，要证明最大误差在安全范围内（可用区间运算），或对计算结果而不是输入做越界检查。
- **编码审查**：整数运算重点查除法与右移，特别是负数的算术右移/截断（本例 `-64 >> 12 = -1`）和定点格式转换（SkFixed → SkFDot6 的 `>> 10`）。
- **测试**：对接近图像边界的坐标做模糊测试和枚举（原文作者即用人工审计 + 贴近边界的模糊测试 + 暴力遍历）。
- **检测思路**：可疑输入是「极负小数的路径坐标 + shape-rendering=crispEdges + 渐变填充」的 SVG。
