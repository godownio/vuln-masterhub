---
id: ctf-forensics-wbstego4open-pdf-decode-extract
title: wbStego4open PDF 隐写提取：用 wbStego4open 载入 stego.pdf → Decode → 选目标文件 → 密码（可空）→ 保存出 flag.txt
type: scenario
domain: ctf
path: ctf/forensics
technique: wbstego4open-pdf-decode-extract
tags:
- ctf
- forensics
- stego
- pdf
- wbstego
- tool
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1485
  verified_at: '2026-12-21T18:26:41+08:00'
  notes: 已对照原文全文与配图核对，机制与操作步骤与原文一致；原文未给受影响版本
url: /docs/ctf/forensics/ctf-forensics-wbstego4open-pdf-decode-extract/
draft: false
kb_aliases:
- wbStego4open
- PDF 隐写提取
- wbStego PDF
- PDF 信息隐藏
- wbStego4open Decode
---

## 一句话结论

PDF 隐写的一种常见做法是用 wbStego4open（可把文件隐藏进 BMP、TXT、HTM、PDF 等载体）：拿到可疑 `stego.pdf` 后，用 wbStego4open 载入该文件 → 向导 Step 2 选 `Decode` → Step 3 选择目标文件 → Step 4 输入密码（原文为空密码，直接跳过）→ Step 5 指定保存为 `flag.txt`，打开即得隐藏内容。

## 原理

- **wbStego4open 是什么**：一种把文件隐藏到 BMP、TXT、HTM、PDF 等载体文件中的隐写工具（原文用它做 PDF 载体隐写）。
- **提取流程就是编码的逆过程**：`Decode` 模式载入载体文件，工具从 PDF/载体的冗余位中读出隐藏数据流（可带口令加密；原文空密码），还原出隐藏文件。
- **判定线索**：PDF 正常打开但内容与文件大小不符、题面/提示出现 wbStego、或 PDF 结构有异常；常见 PDF 隐写还有隐藏文字（白色字等）、注释、[metadata] 等，wbStego 只是其中一种工具。
- **样本**：原文 `stego.pdf` 空密码 Decode 出 `flag.txt`（原文 `flag{CTF_is_funny}`）。

## 触发条件

- CTF Misc/取证 给 PDF，提示或怀疑隐写。
- 有 wbStego4open（Windows GUI 工具）。

## 利用步骤

1. 找到 `stego.pdf`。
2. 打开 wbStego4open，Step 1 文件介绍。
3. Step 2 选择 `Decode`。
4. Step 3 选择目标文件 `stego.pdf`。
5. Step 4 输入加密密码（原文空密码，直接跳过）。
6. Step 5 保存为 `flag.txt`；打开即得 flag。

## PoC

无 PoC（GUI 工具按向导操作）。

## 变体与关联

- [[ctf-forensics-modbus-read-register-pdf-carve-password-hidden-text]]（PDF 隐藏文字）
- [[ctf-forensics-docx-hidden-text-run-des-key-iv]]（Word 隐写）
- 变体：PDF 的其他隐写（隐藏文字、注释、metadata、增量更新里的旧对象）。

## 检测与防御

- PDF 分析：`pdfid`/`pdf-parser`/peepdf 看结构；查看隐藏文字（渲染差异）、metadata、注释。
- CTF 侧：按提示选 wbStego4open Decode；注意空密码也要点过。
