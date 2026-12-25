---
id: ctf-misc-inverted-qr-wubi86-password-image-steganography-decrypt
title: 反色二维码扫码得提示 → 汉字按 86 版五笔编码拼成密码 → 文件名倒序提示 Image Steganography 工具，Decode+Decrypt 解出 flag
type: scenario
domain: ctf
path: ctf/misc
technique: inverted-qr-wubi86-password-steganography-tool-decrypt
tags:
- ctf
- misc
- stego
- qr
- invert-color
- wubi
- password
- image-steganography
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1427
  verified_at: '2026-12-20T14:30:18+08:00'
  notes: 已对照原文与图26-28/30核对：反色后 QR Research 扫出中文提示（图27），文件名倒序为 steganography，Image Steganography 勾选 Decode+Decrypt 输入密码，Output Text 得 flag（图30）；86 版五笔逐字编码拼接为密码字符串与原文一致。卡片未含题目名/flag 值。dedup 仅命中自身，related 候选（RGB 字节流汉信码等）为不同链。domain=ctf 与 path=ctf/misc 一致；原文无组件版本；非 DoS。
url: /docs/ctf/misc/ctf-misc-inverted-qr-wubi86-password-image-steganography-decrypt/
draft: false
kb_aliases:
- 二维码反色扫码
- 五笔编码当密码
- Image Steganography 解密
- 文件名倒序提示工具
- yhpargonagets steganography
- 隐写工具密码解密
---

## 一句话结论

二维码图像黑白反色导致扫码失败：先用图像工具做反色处理，再用 QR Research 扫码得到一句中文提示（「你会五笔吗」）；把提示里每个汉字换成 86 版五笔输入码并拼接作为密码；图片文件名倒序拼写恰好是工具名 `steganography`，提示用 Image Steganography 工具选择 Decode + Decrypt，输入该密码即可解出 flag。

## 原理

- **反色二维码**：QR 解码依赖黑模块/白背景的对比与定位图形；反色图（白码黑底）很多扫码器不认，先对整图求反色（Photoshop/光影魔术手等「反色」）再扫即可。
- **五笔 86 版编码作答**：提示「你会五笔吗」指向把汉字转五笔字型编码（86 版，每个字 1–4 个字母，如 你=wqiy、会=wfcu、五=gghg、笔=ttfn、吗=kcg），逐字查表拼接得到一串字母密码。
- **文件名倒序提示工具**：附件名 `yhpargonagets` 倒过来就是 `steganography`，即 Image Steganography 该隐写工具；用其 Decode 模式 + Decrypt（解密）并输入密码，Output Text 即可显示隐藏的 flag。
- **为什么需要对应工具**：该工具用自有算法把文本嵌入图像（Encode/Decode + 可选密码），LSB/Stegsolve 等通用手段读不出，必须用同名工具解密。

## 触发条件

- 题目给出一张二维码图片（可能反色/异常），或扫码得出中文提示。
- 附件文件名可疑（倒序/乱序可拼出工具名或单词）。
- 目标工具对隐藏文本支持密码（Decode + Decrypt）。

## 利用步骤

1. 下载附件，扫不出来 → 图像工具反色 → QR Research 扫码，读出中文提示「你会五笔吗」。
2. 注意到文件名倒序为 `steganography`，找到同名隐写工具 Image Steganography。
3. 用 86 版五笔把提示五个字逐字编码：你=wqiy、会=wfcu、五=gghg、笔=ttfn、吗=kcg → 拼接 `wqiywfcugghgttfnkcg`。
4. 工具中选 Decode → 选图片 → 勾选 Decrypt → Password 填上一步字符串 → Start → Output Text 显示 flag。

## PoC

```text
# 1) 反色并扫码
Lightroom/Photoshop/光影魔术手 对 yhpargonagets.png 执行「反色」→ QR Research 扫码
# 输出提示：你会五笔吗

# 2) 文件名倒序 → 工具名
"yhpargonagets"[::-1] == "steganography"  → Image Steganography 工具

# 3) 86 版五笔编码（可用在线 wubi 查询核对）
你 = wqiy
会 = wfcu
五 = gghg
笔 = ttfn
吗 = kcg
密码 = wqiywfcugghgttfnkcg

# 4) Image Steganography：Decode 选图 → 勾 Decrypt → 输入密码 → Output Text → flag
```

## 变体与关联

- 变体：二维码异常还可为镜像/旋转/透视形变（参考 [[ctf-forensics-perspective-warped-qr-angle-scan]]）；反色可用脚本 `ImageOps.invert` 批量处理。
- 变体：密码来源也可由提示做其他编码（拼音、base64、区位码），五笔要明确 86 还是 98/新世纪版本。
- 变体：同类隐写工具有 SteganPEG、steghide、OpenStego、cloacked-pixel 等，文件名/提示常点名对应工具。
- 边界：工具密码区分大小写与版本；若换用通用 LSB 工具读不出，说明是工具私有格式。

## 检测与防御

- 检测：对可疑图片跑通用隐写工具与反色扫码；观察文件名/文本提示是否指向特定工具。
- 防御（发布侧）：CTF 手法；现实中密码提示不要随文件同附。
