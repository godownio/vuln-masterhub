---
id: ctf-forensics-jpeg-sof-height-increase-cropped-content
title: 修改 JPEG SOF 段高度字段恢复被裁切的下半部分：图中藏口令解压取 flag
type: scenario
domain: ctf
path: ctf/forensics
technique: jpeg-sof-height-patch-cropped-content
tags:
- ctf
- forensics
- stego
- jpeg
- image
- header-patch
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1081
  verified_at: '2026-12-12T15:37:40+08:00'
  notes: 已对照原文与img 50/51核对；随波逐流修改JPG高度1920与隐藏口令回显一致；SOF结构说明正确
url: /docs/ctf/forensics/ctf-forensics-jpeg-sof-height-increase-cropped-content/
draft: false
kb_aliases:
- JPG 修改高度
- JPEG SOF0 高度
- 图片下半部分隐藏
- 修改宽高露口令
- 随波逐流改 JPG 高度
---

## 一句话结论

取证题图片只显示上半部分、提示“左下角/底部有东西”时，多半是 JPEG 的 SOF 段（`FFC0`/`FFC2`）高度字段被改小：把高度改回原始值（如 1920）重新保存，解码器就会把仍留在码流里的下方 MCU 行一并解出，露出藏在底部的口令，用于解压取 flag。

## 原理

- **JPEG 尺寸由 SOF 段声明**：SOF0（baseline）/SOF2（progressive）段结构为 `FFC0 | 长度(2) | 精度(1) | 高度(2) | 宽度(2) | 分量数...`；解码器按声明的宽高决定解码多少 MCU 行，码流中多余的压缩数据会被忽略。
- **裁剪式隐写**：把高度字段改小但保留完整熵编码数据，图片查看器只显示上半部分；把高度改回较大值，解码器继续按原码流解码，下方本应被裁掉的内容被还原。
- **JPEG 无校验**：与 PNG 的 IHDR+CRC 不同，JPEG 尺寸字段改动不需要重算 CRC（部分工具仍会提示），因此可直接 hex 编辑或用 CTF 工具修改。
- **识别特征**：图片画面在某行突然结束/构图不完整；文件体积相对可见内容偏大；题目提示“修改宽高/高度/底部”。
- **为什么成立**：压缩数据与尺寸元数据分离，尺寸只是解码范围参数，原图数据未被真正删除。

## 触发条件

- 拿到 JPEG 图片（可能来自内存 dump、压缩包、附件），画面明显被裁切或题面提示底部有内容。
- 有 hex 编辑器/图片工具/CTF 编码工具可修改 SOF 高度。
- 原始高度未知时可按常见分辨率（1080/1200/1920 等）或文件内码流长度估算尝试。

## 利用步骤

1. 用 010/binwalk 查看 JPEG 结构，定位 `FFC0`（或 `FFC2`）SOF 段，确认当前高度值。
2. 修改高度字段为更大的合理值（如 1920），保存为新文件；或用随波逐流等 CTF 工具的“修改 JPG 高度”功能。
3. 打开新图查看底部露出的内容（文字/口令/二维码）。
4. 将得到的口令用于解压同源压缩包或解卷，读取 flag。
5. 若改大后出现花屏/灰条，说明码流中实际没有更多行；改用宽度或其他方向尝试。

## PoC

```python
data = bytearray(open("gift.jpg", "rb").read())
i = data.find(b"\xff\xc0")
if i < 0:
    i = data.find(b"\xff\xc2")
# SOF: FF C0 len(2) precision(1) height(2) width(2)
old = int.from_bytes(data[i+5:i+7], "big")
print("old height:", old)
data[i+5:i+7] = (1920).to_bytes(2, "big")
open("gift_fixed.jpg", "wb").write(data)
```

```text
修改后图片底部显示：Passwd: <口令>
```

## 变体与关联

- 字段变体：宽度字段同理可恢复被裁掉的右侧内容；PNG 对应 IHDR 宽高（需重算 CRC，见关联卡）。
- 工具变体：010/hex 手工改、随波逐流 CTF 编码工具、专用脚本；原理相同。
- 组合变体：底部内容可能是二维码/坐标，需接扫码或坐标重绘。
- 关联：[[ctf-forensics-png-ihdr-width-height-crc32-brute-force]]（PNG IHDR 尺寸修复）、[[ctf-forensics-aztec-barcode-password-appended-image-carve-png-ihdr-height-fix]]（PNG 高度修复后读条码）、[[ctf-forensics-coordinate-points-replot-qr-image]]（坐标重绘二维码）。
- 边界：若出题人裁切时同步丢弃了多余码流，改高度无法恢复；progressive JPEG 的 SOF2 结构相同但后续扫描数据组织不同，需注意。

## 检测与防御

- 取证侧：先检查 SOF 高度与画面是否匹配，再尝试改大；改前备份原文件。
- 防御侧：该手法属于 CTF 隐写；真实场景中裁切并不能擦除数据，敏感图片应重新编码/重采样而非仅改尺寸字段。
- 检测特征：JPEG SOF 高度与图像内容边缘不一致；文件体积异常；修改高度脚本痕迹。
