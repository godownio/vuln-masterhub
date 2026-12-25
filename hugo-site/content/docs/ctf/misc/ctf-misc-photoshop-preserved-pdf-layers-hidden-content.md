---
id: ctf-misc-photoshop-preserved-pdf-layers-hidden-content
title: Photoshop 保留编辑能力的 PDF 隐藏图层：EXIF Software 识别编辑痕迹，用 Photoshop 重开 PDF 查看隐藏图层内容
type: scenario
domain: ctf
path: ctf/misc
technique: photoshop-preserved-pdf-layers-hidden-content
tags:
- ctf
- misc
- stego
- pdf
- photoshop
- layers
- exif
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1019
  verified_at: '2026-12-10T02:29:58+08:00'
  notes: 已对照原文与图39/41/43核对：EXIF Software=Adobe Photoshop 22.1 (Windows)、ExifImageWidth/Height、Compression=JPEG (old-style) 与图层 flag2/背景、part2=_attentive_and_conscientious} 均一致；无 sources/URL 残留，路径合法。未验证点：“Preserve Photoshop Editing Capabilities”勾选为对 PDF 可重开图层的标准机制解释，原文仅写“用过ps”未明示勾选项；dedup 与 ctf-misc-tiff-multilayer-hidden-image 为相关不同容器，非同链。
url: /docs/ctf/misc/ctf-misc-photoshop-preserved-pdf-layers-hidden-content/
draft: false
kb_aliases:
- PDF 图层隐藏
- Photoshop 图层隐写
- 保留 Photoshop 编辑功能
- EXIF Software 线索
- 多图层文件隐藏 flag
---

## 一句话结论

当附件是 PDF/图片类文件且元数据显示 `Software: Adobe Photoshop` 时，该文件很可能是以「保留 Photoshop 编辑功能」方式另存的，普通阅读器只渲染拼合后的页面，用 Photoshop 重新打开可恢复原始图层，被隐藏/被覆盖的文字图层（如 `flag2`）在图层列表中直接可见，读出即得隐藏内容。

## 原理

- Photoshop「另存为 PDF」时若勾选 **Preserve Photoshop Editing Capabilities**，会把可编辑的图层数据一并写入文件（PDF 内嵌 PSD 结构）；普通 PDF 阅读器只显示页面渲染结果，不暴露图层。
- 图片/PDF 元数据中 `Software: Adobe Photoshop 22.1 (Windows)`、`ExifImageWidth/ExifImageHeight`、`Compression: JPEG (old-style)` 等字段提示文件经过 Photoshop 编辑处理——这是 CTF 中「文件里可能藏图层」的强线索。
- Photoshop 重新打开该文件时优先读取内嵌图层数据，图层面板列出 `flag2`、`背景` 等图层；隐藏或排在下层的文字图层内容不在普通视图呈现，而在编辑器里可见/可导出。
- 与 TIFF 多页/多图层隐藏同理：多图层容器格式的「逻辑内容」大于「渲染内容」，直接看渲染结果的工具会漏掉其它层。

## 触发条件

- 附件为 PDF/PSD/TIFF 等可携带多图层的文件（或改过后缀的同类文件）。
- 元数据显示由 Photoshop 编辑/导出；常规打开只看到背景图，flag 不完整。
- 本地有 Photoshop（或支持读取 PSD 图层的替代工具）。

## 利用步骤

1. 用 `exiftool` 查看元数据，确认 `Software` 字段（如 Adobe Photoshop）与图像尺寸/压缩信息。
2. 用 Photoshop 打开该 PDF（若提示导入 PDF，保留图层/编辑能力相关选项；文件若内嵌 PSD 数据则直接以图层形式打开）。
3. 打开「窗口 → 图层」面板，逐个显示/切换图层（本例有 `flag2` 与 `背景` 两层，flag2 为文字图层）。
4. 读取文字图层内容（本例 `part2:_attentive_and_conscientious}`），与其它 part 拼接得到完整 flag。

## PoC

```bash
exiftool challenge.pdf | grep -iE "software|photoshop|image width|image height"
# Software: Adobe Photoshop 22.1 (Windows)
# 然后用 Photoshop 打开该 PDF，图层面板显示 flag2 / 背景 两个图层
```

## 变体与关联

- [[ctf-misc-tiff-multilayer-hidden-image]]：TIFF 多页/多图层隐藏，同类「图层容器 ⇏ 单层渲染」思路，容器不同。
- 其他变体：PSD 改名/嵌套、PDF 可选内容组（OCG）图层、Illustrator/InDesign 保留编辑数据；思路相同——找能解析逻辑图层的编辑器打开。
- 与普通图片 LSB/隐写不同：数据是合法图层结构，不是像素域修改。

## 检测与防御

- **CTF/出题视角**：这是读取隐藏图层的正常解法；若想避免被查看，应拼合图像后导出并清除图层与元数据。
- **防御**：对外发布文件前用「拼合/Flatten」保存、移除编辑能力与 XMP/EXIF 元数据；对内部文档做脱敏检查时同样检查图层与隐藏页。
