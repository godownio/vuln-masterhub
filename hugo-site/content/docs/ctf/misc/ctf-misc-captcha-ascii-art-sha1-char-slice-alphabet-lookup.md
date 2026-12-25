---
id: ctf-misc-captcha-ascii-art-sha1-char-slice-alphabet-lookup
title: 交互题 ASCII 验证码识别：450 列宽文本按 18 列切成 25 个字符块，sha1(块文本) 查预标注哈希字典直接得答案
type: scenario
domain: ctf
path: ctf/misc
technique: captcha-ascii-art-sha1-char-slice-alphabet-lookup
tags:
- misc
- captcha
- sha1
- ascii-art
- interactive
- script
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1396
  verified_at: '2026-12-19T22:47:37+08:00'
  notes: 已对照原文脚本核对 450 列 18 列切片 25 字符与 sha1 字典查表；原文未给受影响版本
url: /docs/ctf/misc/ctf-misc-captcha-ascii-art-sha1-char-slice-alphabet-lookup/
draft: false
kb_aliases:
- ASCII 验证码识别
- sha1 查表识别验证码
- 等宽字符切片识别
- 哈希字典 OCR
- 交互题验证码自动答题
---

## 一句话结论

交互题每次给出等宽文本画成的验证码时，把每行（原文 450 字符宽）按固定 18 列切成 25 个字符的竖向条带，并把所有行中属于第 n 个字符的片段上下拼成该字符的文本位图；对这段文本算 `sha1` 当指纹查预建字典（`{sha1(字符位图文本): 字符}`），字典里没有的位图先人工标注一次入表，之后自动把 25 个字符拼好发送即可通过。

## 原理

- **输入结构**：服务端发 `captcha: ` 提示前的若干行文本，每行长度 450 = 25 个字符 × 18 列；第 n 个字符的位图 = 所有 450 行长文本中 `[n*18 : n*18+18]` 的片段按行拼接。
- **固定字形 → 哈希指纹稳定**：同一字符的位图文本逐字节相同，`sha1(位图文本)` 是稳定指纹；字符集有限（大小写字母、数字、若干符号），跑几轮后字典就能全覆盖。
- **为什么用哈希查表**：不依赖图像处理/OCR，只做字符串切片 + 哈希；`detect(char)` 对未知哈希 `raw_input()` 人工标注并保留字典（原文由人标注一次）。
- **发送细节**：25 个识别结果拼成答案后加 `\r\n` 发送；若收到 `bad robot` 说明答错/超时。

## 触发条件

- 验证码由固定字体的等宽文本栅格构成；
- 每个字符占的列宽固定、位置等宽；
- 交互协议明文可脚本化；
- 字符集有限且稳定。

## 利用步骤

1. 连服务，`recv` 到含 `captcha: ` 提示的数据后按 `\n` 分行，筛出 `len(line)==450` 的行。
2. 对 n in 0..24：把每行 `line[n*18 : n*18+18]` 拼成 `char`（每段加换行）。
3. `detect(char)`：`sha1(char).hexdigest()` 查字典，未知则人工标注后写入字典。
4. 把 25 个结果拼接 + `\r\n` 发送，循环到出现 flag。

## PoC

```python
import hashlib, socket, time
alphabet = {}   # sha1(字符位图文本) -> 字符，跑一轮后持久化

def detect(char):
    cid = hashlib.sha1(char.encode()).hexdigest()
    if cid not in alphabet:
        print(char)
        alphabet[cid] = input("what's that: ")
    return alphabet[cid]

s = socket.create_connection((host, port)); buf = ""
while True:
    buf += s.recv(65535).decode('latin1')
    if 'flag' in buf or buf.endswith('d robot\n'):
        print(buf); break
    if buf.endswith('aptcha: '):
        lines = buf.split('\n')
        ans = ""
        for n in range(25):
            char = "".join(line[n*18:n*18+18] + '\n' for line in lines if len(line) == 450)
            ans += detect(char)
        s.send((ans + "\r\n").encode()); buf = ""; time.sleep(0.1)
```

## 变体与关联

- 变体：不同宽度/多行字符的 ASCII CAPTCHA；带随机噪声或字形抖动时需先归一化，或改按连通域/列投影切分；图像型验证码改用 OCR 或模板匹配；字典可改用感知哈希/像素矩阵哈希。
- 关联：属交互题脚本化自动化技巧，与 [[ctf-misc-interactive-checker-missing-index-upper-bound]] 同属交互协议自动应答场景。

## 检测与防御

- 防御：验证码每次换随机字形/几何扭曲/噪声或改用不可精确哈希匹配的渲染；加答题超时、限速与 `bad robot` 封锁。
- 分析：对交互题的固定字形文本验证码，优先切片 + 哈希字典方案。
