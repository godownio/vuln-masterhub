---
id: ctf-forensics-broken-barcode-stripe-duplicate-repair
title: 残缺的一维条形码：在画图中用矩形选区复制一段完好条纹、Ctrl+上下键平移补齐缺口，再用 BcTester 扫码
type: scenario
domain: ctf
path: ctf/forensics
technique: broken-barcode-stripe-rectangle-copy-paint-repair
tags:
- ctf
- forensics
- stego
- barcode
- repair
- paint
- image
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1427
  verified_at: '2026-12-20T14:30:14+08:00'
  notes: 已对照原文与图18-20核对：残缺一维条形码（图19），画图矩形选区 + Ctrl 方向键平移复制条纹补齐（图20），BcTester 扫码，与卡片一致；原文未说明条码制式，Code128/Code39 举例为通用背景。dedup 仅命中自身，候选均为 different 链。domain=ctf 与 path=ctf/forensics 一致；原文无组件版本；非 DoS。
url: /docs/ctf/forensics/ctf-forensics-broken-barcode-stripe-duplicate-repair/
draft: false
kb_aliases:
- 残缺条形码修复
- 条形码残缺还原
- 画图复制条纹补全条码
- BcTester 条形码解码
- 一维码残缺修复
---

## 一句话结论

给出的图片是一维条形码的残缺版本（大量条纹缺失、只剩分散的竖向条纹块），一维码的每一列条纹在同一高度范围内是重复的：在画图里用矩形选区框住一段完好的连续条纹，按住 Ctrl 按上下方向键把选区反复平移复制，即可把缺口填满、还原完整条形码，再用 BcTester 等扫码工具读出 flag。

## 原理

- **一维条形码的结构**：Code128/Code39 等一维码是一行黑白交替的竖条，编码信息只在水平方向（条纹宽度序列），竖直方向在条纹有效高度内每一列完全相同。因此只要某一列的条纹有一段是完好的，就能把这一列的有效条纹上下平移复制，补全该列的缺口。
- **破坏手法**：出题人把一张完整条码图用橡皮擦/遮罩擦掉许多水平带，留下散乱的条纹片段；人眼看不出内容，但每一条竖线在残留片段里仍然对齐（列位置不变）。
- **修复**：在画图（mspaint）中用矩形选区选中一段完整的条纹带，按住 Ctrl 拖动/按上下方向键将选区平移并复制到空白带，反复铺满整张图；因列对齐不变，拼回的是原始条码。
- **扫码**：用 BcTester（或其它条码识别工具）读取修复后的图，得到条码内容（题目 flag 的解密内容）。

## 触发条件

- 题目给的图片形似「被撕开/散架的条形码」，提示拼好/还原。
- 条纹竖直对齐、多条残片拼起来能看出竖向条码纹理（原文图 19 可见上下多排碎片都对同一组列）。
- 有任意可做矩形选区复制的图像软件与条码扫描器。

## 利用步骤

1. 观察图片：条纹碎片在列方向对齐，判断是一维条码被擦除了水平带。
2. 在画图中用矩形框选一块连续完好的条纹（尽量选一条高度完整、能覆盖照段落差的竖条带）。
3. 按住 Ctrl 拖动（或 Ctrl+方向键）把选区复制平移到相邻空白带；逐带补齐，直至整张图布满完整竖条。
4. 用 BcTester 打开修复后的图扫码，读出条码内容，按题目格式提交。

## PoC

```text
无脚本 PoC：纯图形操作。
1) mspaint 打开 broken.bmp
2) 矩形选择完整条纹带（如从残留片段取一整列高度）
3) 按住 Ctrl + 鼠标拖动 / Ctrl + 上/下方向键 复制到空白区域
4) 重复填满后另存，BcTester 打开 → 扫描 → flag
```

## 变体与关联

- 变体：也可写脚本修复——对每一列取所有非白像素的 y 范围，把最连续的一段条纹垂直重复填充（把整列按有效高度平铺）。
- 变体：条码类型不同（Code128/Code39/EAN），BcTester/在线扫描器都可解；也可用 zbarimg 命令行。
- 关联：[[ctf-forensics-barcode-png-multichannel-qr-row-rebuild]]（另一种条码/二维码重建：多通道取数按行重建 21×21 QR）；[[ctf-forensics-1bpp-qr-row-shift-frame-recovery]]（按行移位还原二维码）。
- 边界：若碎片旋转/缩放或列不对齐，需要先校正几何；若条码竖条被横向撕裂（列不完整），需改为按列拼接而非按列复制。

## 检测与防御

- 检测：检查图片中是否只有片段条纹、列向对齐性强（说明原为一维码）。
- 防御（发布侧）：CTF 手法，无防御面；现实中对条码残缺图直接重拍/重扫即可。
