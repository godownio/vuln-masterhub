---
id: ctf-misc-whitespace-visible-code-hidden-whitespace-program
title: 可见代码是障眼法：Whitespace 解释器忽略非空白字符，把整段文本交给它就运行藏在行间的空白程序
type: scenario
domain: ctf
path: ctf/misc
technique: whitespace-ignores-non-whitespace-hidden-program
tags:
- ctf
- misc
- whitespace
- esolang
- stego
- gzip
- encoding
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1428
  verified_at: '2026-12-20T14:45:14+08:00'
  notes: 已对照原文与截图核对：gzip 解压后为混淆 JS 文本，浏览器 console 弹 nope；原文把整段文本粘进 Whitespace 在线解释器运行得到答案。'空白字符构成 Whitespace 程序'为结合截图的判断，卡中已记 confidence=medium；解压命令修正为 gzip -d message.code.gz。未本地复现。
url: /docs/ctf/misc/ctf-misc-whitespace-visible-code-hidden-whitespace-program/
draft: false
kb_aliases:
- Whitespace 语言隐写
- 行间空白藏指令
- 空白字符程序
- esolang 识别 Whitespace
- gzip 里的空白代码
- 看得见的是诱饵 空白才是程序
---

## 一句话结论

一个 gzip 压缩的文本文件解压后是一大段看起来像（混淆过的）JavaScript 的代码，直接运行只弹 “nope”；真正要读的是“行间”——Whitespace 语言规定只有空格(0x20)、Tab(0x09)、换行(0x0A)参与语法，其余字符一律忽略。把整段文本原样粘进 Whitespace 解释器运行，夹在可见代码中的空白字符构成 Whitespace 程序并输出答案。

## 原理

- 附件先认格式：`file` 显示 gzip（魔数 `1f 8b`），改名 `.gz` 后 `gzip -d` 解压得到文本。
- 解压出的文本看着像 JS：在浏览器控制台里跑只弹一个 “nope”，是正面方向的诱饵。
- Whitespace 是只有三种有效字符的 esolang：Space / Tab / LF 组合成栈操作、算术、堆与 IO 指令；规范明确其他任何字符都被忽略（等同注释）。因此一段能被浏览器当 JS 执行的内容里，只要空白字符按 Whitespace 语法排列，它同时就是一段 Whitespace 程序。
- 这就是“读行间”的字面意思：读行与行之间（空白字符）。把整段文本（不必手动剔除可见字符）提交给 Whitespace 解释器（如 vii5ard.github.io/whitespace），解释器忽略所有非空白字符，只执行隐藏的 Whitespace 指令流 → 输出答案。
- 同族：JSFuck（只用 6 个字符写 JS）、Ook!（`Ook.`/`Ook?` 组合编码 Brainfuck）等 esolang 都是 CTF 编码/隐写题常客；拿到一段“跑起来只报错/没结果”的代码时，先想它是不是另一种语言。

## 触发条件

- 附件是 gzip/zip 等压缩文本或直接是文本；
- 直接运行/浏览只得到错误或假结果（如弹 nope）；
- 文本含大量空白字符，题面暗示“行间/空白”；
- 有 Whitespace 解释器（在线或本地）。

## 利用步骤

1. `file` 识别 gzip → `mv message.code message.code.gz && gzip -d message.code.gz`。
2. 在浏览器/控制台运行看到只有 “nope”，判定为诱饵。
3. 打开 Whitespace 在线解释器（vii5ard.github.io/whitespace），把整段解压文本粘贴进去点 Run。
4. 解释器忽略非空白字符，执行空白指令流，输出答案。

## PoC

```text
$ file message.code
message.code: gzip compressed data
$ mv message.code message.code.gz && gzip -d message.code.gz
$ cat -A message.code | head   # 看空白字符分布；文本形似混淆 JS（大量 []()!+ 组成的诱饵）
```

```text
# 在线 Whitespace 解释器：粘贴整段解压文本 -> Run -> 输出 flag
# 本地也可用 Whitespace 参考解释器读同一文件（其余字符被忽略）
```

（无攻击脚本；本卡是 CTF misc 解码流程。）

## 变体与关联

- [[ctf-forensics-mp3-appended-image-bitstream-mp3stego-jsfuck]]（JSFuck 层）
- [[ctf-misc-zero-width-unicode-binary-quinary-stego]]（零宽字符隐写）
- [[ctf-forensics-snow-whitespace-binwalk-known-plaintext-zip]]（SNOW 空白隐写：那是在文本行尾追加空格/Tab 编码，本卡是整段文本本身按 Whitespace 语法解释）
- [[ctf-misc-punctuation-2bit-encoding]]、[[ctf-misc-gif-frame-duration-ascii-stego]]
- 边界：按规范 Whitespace 解释器忽略非空白字符，但个别实现可能报错；若文本中空白字符不足以构成合法 Whitespace 程序，则考虑 JSFuck 解码或其他层。

## 检测与防御

- 识别：`cat -A`/`cat -te` 观察空格/Tab/换行分布；统计空白字符种类与连续段；用 esolang 解释器试探。
- 分析：先 `file` 判类型，再逐层解压；把可见诱饵与空白载荷分开看（“读行间”）。
- 出题/取证：对疑似多解文本可做空白归一化对照；保留原始文件，别让编辑器自动裁剪行尾空白。
