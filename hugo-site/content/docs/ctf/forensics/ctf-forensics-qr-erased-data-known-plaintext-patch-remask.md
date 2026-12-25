---
id: ctf-forensics-qr-erased-data-known-plaintext-patch-remask
title: 残缺二维码用已知明文补丁修复：格式信息解出 ECC Q 与掩码 7，读数据模块反掩码，按字节模式补已知 flag 格式再重掩码扫码
type: scenario
domain: ctf
path: ctf/forensics
technique: qr-erased-data-known-plaintext-patch-remask
tags:
- forensics
- qr
- qrcode
- reed-solomon
- known-plaintext
- mask
- image
- ctf
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1431
  verified_at: '2026-12-20T16:15:44+08:00'
  notes: 已对照原文核对：25x25 版本 2、格式信息解出 ECC Q 与掩码 7、掩码公式、字节模式（4 位模式+8 位长度+每字符 8 位）、偏移 4+8、长度 0b00010100、补已知前后缀后重掩码扫码均为原文文字所述（原文该节截图在 tmp 中缺失，卡内已注明）；原 flag 字符片段已脱敏移除，仅留通用手法；未实测。
url: /docs/ctf/forensics/ctf-forensics-qr-erased-data-known-plaintext-patch-remask/
draft: false
kb_aliases:
- 残缺二维码修补
- QR 数据区被擦除
- 二维码已知明文补丁
- QR 字节模式手工解码
- QR 格式信息掩码 7
- QR 重掩码扫码
---

## 一句话结论

当二维码（版本 2，25×25）右侧数据区被擦除、扫码器无法识别时，可按 QR 规范手工修复：读格式信息得到 ECC 级别 Q（25%）与掩码 7，按数据路径读出位流并反掩码，按字节模式（4 位模式 + 8 位长度 + 8 位/字符）解析；把已知的 flag 格式前缀/后缀（及由后缀确定的长度）补进对应数据码字，再按同一掩码重掩码画回模块图，最后交给扫码器——Reed-Solomon 纠错码会自动补出剩余未知字节。

## 原理

- **版本与结构**：版本 2 = 25×25 模块；格式信息共 15 位（两份冗余），编码 ECC 级别（L/M/Q/H）与掩码号（0–7），自带 BCH 纠错。
- **掩码**：数据模块的每一位要与掩码异或。掩码 7 的条件是 `((row + column) % 2 + (row * column) % 3) % 2 == 0`（为真则翻转）。读取时对同一位置反掩码即可还原数据码字。
- **数据路径**：从右下角开始按 2 列一组、上下蛇形（zigzag）遍历非功能模块，读出位流；前 4 位是模式指示符（字节模式 = `0100`），接着 8 位是字符数，之后每 8 位一个字符；数据码字之后是 ECC 码字。
- **已知明文当 crib**：flag 格式固定（如已知前缀 `FLAG{`，或由残留内容读出结尾），因此总长度可确定（例：20 = `0b00010100`），把已知字符按字节模式写回数据码字、长度字段写成已知值；剩余未知字节省着不动。
- **靠纠错收尾**：ECC 级别 Q 有约 25% 的纠错能力；只要未知/错误的码字在纠错容量内，把补丁后的位流按原掩码重新异或、画回 25×25 模块图，标准扫码器（zxing 等）即可纠正并解出完整内容。也可以直接做 Reed-Solomon 校验子纠错，但重画后扫码更省事。
- **为什么有效**：QR 是系统码（数据码字 + 校验码字），已知任一位置的数据码字都能减少未知量；把“已知明文”填回去相当于给解码器提供正确输入，而不是破解编码。

## 触发条件

- 二维码部分数据模块缺失/被涂改，但三个定位图案与格式信息仍可读出（能确定版本、ECC 级别、掩码）；
- 已知明文格式（flag 前缀），最好还能从残留信息读出后缀或长度；
- 纠错级别（Q/H 更好）足以覆盖未知码字数。

## 利用步骤

1. 由定位图案确定版本（25×25 → 版本 2），读出 15 位格式信息，查表得到 ECC 级别（本例 Q）与掩码（本例 7）。
2. 按 QR 数据区遍历顺序（两列一组、上下交替）把模块读成位流；对数据模块位用掩码 7 公式反掩码。
3. 解析字节模式：`mode = bits[0:4]`（应等于 `0100`）、`length = bits[4:12]`；用已知后缀/前缀确定字符数（例：20 → `00010100`）；数据从偏移 `4 + 8 = 12` 位开始，每 8 位一个字符。
4. 把已知前缀/后缀（以及中间能读出的字符）写入对应码字位置，长度字段写已知值。
5. 用同一掩码 7 对数据模块重新异或，把位流画回 25×25 图像（保留功能图案）。
6. 用 zxing 等扫码器识别，读取纠错后的内容；若扫不出，说明未知字节超出纠错容量，补充更多已知字符后重试。

## PoC

```python
def mask7(r, c):
    return ((r + c) % 2 + (r * c) % 3) % 2 == 0   # 条件成立 -> 翻转

# 1) 读 15 位格式信息 -> (ecc_level, mask_id)，确认 ecc=Q, mask=7
# 2) 按 QR 数据路径读模块，得到 bits；对数据模块位 XOR mask7(r,c) 反掩码
# 3) 字节模式解析 + 已知明文补丁
def patch_bytes(bits, length, known):
    bits = list(bits)
    bits[0:4] = list(f"{0b0100:04b}")            # byte mode
    bits[4:12] = list(f"{length:08b}")           # 字符数（已知）
    for idx, ch in known.items():                # idx: 字符序号
        start = 12 + idx * 8
        bits[start:start + 8] = list(f"{ord(ch):08b}")
    return bits

# 4) 再掩码（对每个数据模块位 XOR mask7）并画回 25x25 图 -> zxing 扫码
```

说明：仅用于授权测试/竞赛环境；掩码、功能图案位置等按 QR 规范实现。

## 变体与关联

- 变体：数据区缺失但 ECC 码字完整时，也可先反掩码读出已知数据码字，用 Reed-Solomon 校验子求解未知数据码字（不必重画图）。
- 关联 [[ctf-forensics-qr-4x4-tile-reorder]]、[[ctf-forensics-perspective-warped-qr-angle-scan]]、[[ctf-forensics-1bpp-qr-row-shift-frame-recovery]] 等：那些是几何/像素层面的二维码修复，本卡是数据层按规范补丁。
- 关联 [[ctf-forensics-coordinate-points-replot-qr-image]]：坐标重绘成图；本卡是比特流重掩码成图。
- 边界：格式信息被毁且无法恢复时，需枚举 32 种（ECC×mask）组合尝试；未知码字超过纠错容量时失败。

## 检测与防御

- 出题侧：擦除 QR 数据前确认剩余信息不足；对 ECC 级别选 L（或干脆不给格式信息）。
- 分析侧：先读格式信息再谈修复；先手工解析字节模式拿到长度，再利用已知格式；不要急着暴力纠错。
- 取证/还原：可写齐 QR 规范（mask、数据路径、字节模式）的读/写函数，修复与重建共用一套代码。
