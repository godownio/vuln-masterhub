---
id: ctf-misc-hanxin-code-invert-tile-reassemble-hxdec
title: 汉信码被切割/反色后的恢复：WinHex 分离出 9 张图按序拼接 → Stegsolve 调色后形似二维码但扫不出 → 提示「汉信码」：反色并按四角定位符手工拼成汉信码，在线 hxdec 解码得 flag
type: scenario
domain: ctf
path: ctf/misc
technique: hanxin-code-invert-tile-reassemble-decode
tags:
- ctf
- misc
- stego
- barcode
- hanxin
- inverter
- image
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1440
  verified_at: '2026-12-20T21:21:47+08:00'
  notes: 已对照原文与图 01-04 核对：WinHex 分离 9 张图按序拼接、Stegsolve 调色后类二维码扫不出、按汉信码四角定位符反色手拼、在线 hxdec 识别得 flag 均一致；卡片无赛事名/题名/flag 值。
url: /docs/ctf/misc/ctf-misc-hanxin-code-invert-tile-reassemble-hxdec/
draft: false
kb_aliases:
- 汉信码拼接
- 汉信码反色
- 汉信码隐写
- Han Xin Code 手工拼
- hxdec 在线解码
- 类二维码扫不出
---

## 一句话结论

杂项题里拿到一个内含多张图片的文件：用 WinHex 按顺序分离出 9 张图并拼接，Stegsolve 处理后形似二维码却扫不出来；题目提示「汉信码（Han Xin Code）」后，按汉信码的结构特征（四角各有一个定位符，而 QR 只有三个角）反色并手工拼成完整汉信码，交给在线汉信码识别工具（hxdec）解出 flag。

## 原理

- **汉信码（Han Xin Code）**：中国国家标准（GB/T 27766）的二维条码，与 QR 码相近但识别图案不同——汉信码四角各有一个位置探测图形（QR 只有 3 个角），所以拿「像二维码」的图去扫 QR 解码器必然失败。
- **分离**：原始杂项文件里藏着多张图片数据，可按图片文件头/尾（魔数）在 WinHex 中切出；本题分离出 9 张（拼成的原图是彩色马赛克状）。
- **拼接 + 调色**：9 张按顺序拼接后是一张彩色噪点图；用 Stegsolve 切换颜色通道/反色后得到黑白二值、外观近似二维码的图（因四角定位符与 QR 不同，扫码器无法识别）。
- **反色 + 手工拼**：按汉信码特征把反色后的图块重新摆放/拼补，使四角定位符齐整，得到可识别的汉信码图。
- **解码**：用支持汉信码的在线识别页（原文用 efittech 的 hxdec 页面）识别，直接得到 flag。

## 触发条件

- 杂项题给出一个「图片/文件里套多张图」的素材，需要先分离再拼接；
- 拼出的图「像二维码但扫不出来」，且提示中出现「汉信码」或「Han Xin Code」；
- 手头有支持汉信码的解码器（普通 QR 解码器如 zbar/二维码扫描 App 不支持汉信码）。

## 利用步骤

1. 用 WinHex 打开素材文件，按图片文件头/文件尾分离出内嵌图片（本题 9 张），按顺序拼成一张大图。
2. 把拼好的图放进 Stegsolve，逐通道观察/反色，得到类似二维码的黑白图；用二维码工具尝试扫描——扫不出来。
3. 依据提示「汉信码」：汉信码四角都有定位符；将图反色后按汉信码特征手工拼一个完整码（调整各块位置/补齐定位图形）。
4. 用在线汉信码识别（hxdec）读取拼好的汉信码，得到 flag。
5. 若平台只支持二维码格式，可据此排除 QR，转而寻找汉信码工具或按汉信码规范自行解码。

## PoC

无 PoC（纯手工拼图流程，原文未给出脚本）：

- 工具链：WinHex（分离内嵌图片）→ Stegsolve（通道/反色）→ 在线汉信码识别工具 hxdec（原文最终用其识别出 flag）。
- 关键判断点：图「像二维码但扫不出」+ 提示「汉信码」→ 汉信码四角定位符与 QR 三角定位符的区别。

## 变体与关联

- 关联：[[ctf-forensics-pixel-rgb-byte-stream-zip-binary-image-hanxin]]（另一题：逐像素 RGB 拼 ZIP → 二值图黑 1 白 0 比特流还原汉信码图片）。
- 关联：[[ctf-misc-inverted-qr-wubi86-password-image-steganography-decrypt]]（反色二维码扫码得提示的同类反色思路）。
- 变体：如果提示是「Aztec/Data Matrix/汉信码」，解码器需相应更换；反色也可用 PS/脚本对灰度图做 `255-x`。

## 检测与防御

- 本卡为 CTF 杂项解题手法，不直接产生攻击效果。
- 做题启发：扫码失败时先确认码制（定位符数量/形状）；汉信码四角定位符、Aztec 中心靶心、Data Matrix 是 L 形边。
- 出题/检测侧：对「拼接后二维码被分割/反色」类题目，可在提示中给出码制或提供对应解码器。
