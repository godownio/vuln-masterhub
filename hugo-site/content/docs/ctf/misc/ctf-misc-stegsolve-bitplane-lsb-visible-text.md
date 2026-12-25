---
id: ctf-misc-stegsolve-bitplane-lsb-visible-text
title: StegSolve 位平面直接读出 LSB 文本：Blue plane 1 等位平面显出隐藏手写体 flag
type: scenario
domain: ctf
path: ctf/misc
technique: stegsolve-bitplane-lsb-visible-text
tags:
- ctf
- misc
- stego
- lsb
- bit-plane
- stegsolve
- png
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1360
  verified_at: '2026-12-17T12:44:13+08:00'
  notes: 已对照原文与 StegSolve 截图核对：Blue plane 1 位平面显出隐藏手写体文本 flag，工具操作描述与原文一致；无比赛名/题目名/URL/来源。
url: /docs/ctf/misc/ctf-misc-stegsolve-bitplane-lsb-visible-text/
draft: false
kb_aliases:
- StegSolve 位平面查看
- LSB 位平面文字
- Blue plane 1 隐写
- 最低有效位平面直接读
- StegSolve Frame Browser
---

## 一句话结论

图片隐写最基本的入口：用 StegSolve 打开图片，`Analyse → Frame Browser` 逐位平面翻页（本例 Blue plane 1），某一颜色通道的最低位平面直接呈现出整句手写体文本 flag，无需编程解码。

## 原理

- LSB（最低有效位）隐写：把秘密信息按位替换进像素各通道的最低位。改动 ±1 对肉眼几乎不可见，但把该位平面单独抽出来显示，就是隐藏的图案/文字。
- StegSolve 的 Frame Browser 可对每个颜色通道（R/G/B/Alpha）的每个 bit 平面（0..7）单独显示；LSB 隐写通常在某一通道的 bit 0 或 bit 1 平面出现可见文字/二维码。
- 为何直接可读：出题人把整段文本按位写入某一色道最低位后，该位平面本身就是二值图像（黑底白字），文字直接可认，不需要脚本。

## 触发条件

- 题目给出 PNG/BMP 等无损图片（JPEG 的 LSB 会被有损压缩破坏，少见）；
- flag 或线索被写入某个颜色通道的最低位平面。

## 利用步骤

1. StegSolve 打开图片 → Analyse → Frame Browser。
2. 依次翻 R/G/B 的 bit 0..7（及 Alpha）；常看 0 与 1。
3. 在 Blue plane 1（或某平面）出现文字 → 抄下 flag。

## PoC

无 PoC（GUI 工具操作）；命令行等价物：`zsteg -a image.png`。

## 变体与关联

- 更复杂的 LSB：文字/压缩包按位流嵌入多通道、需按通道顺序拼接（如 `ctf-forensics-tcp-payload-indexed-lsb-bitstream`、`ctf-misc-png-16bit-low8-hidden-bitplane`）。
- 其他位平面隐写：颜色通道差分、alpha 平面、位平面本身是二维码等。
- 工具：StegSolve、zsteg、stegpy。

## 检测与防御

- 检测：无损图片做位平面分析、卡方/RS 分析；文件体积异常。
- 防御：对上传图片重编码（缩放/有损压缩）可破坏 LSB 隐写。
