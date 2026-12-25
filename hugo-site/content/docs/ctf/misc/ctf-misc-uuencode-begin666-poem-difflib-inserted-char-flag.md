---
id: ctf-misc-uuencode-begin666-poem-difflib-inserted-char-flag
title: UUencode 文本插字隐写：文件以 begin 666 开头，用标准 uuencode 解码后与官方逐行解码得到的原文 difflib 比对，差异字符拼出 flag
type: scenario
domain: ctf
path: ctf/misc
technique: uuencode-begin666-difflib-inserted-char-flag
tags:
- ctf
- misc
- stego
- uuencode
- difflib
- text-stego
- python
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1413
  verified_at: '2026-12-20T07:53:08+08:00'
  notes: 已对照原文与截图核对 difflib 差异提取流程；已按截图更正 flag 大小写与差异字符示例。
url: /docs/ctf/misc/ctf-misc-uuencode-begin666-poem-difflib-inserted-char-flag/
draft: false
kb_aliases:
- UUencode 隐写
- begin 666
- uuencode 解码
- difflib 比对提取 flag
- 诗歌文本隐写
- 文本插入字符隐写
---

## 一句话结论

题目给的文本/document 以 UUencode 头 `begin 666 <data>` 开头：官方给的 Python 代码逐行包上 `begin 666 <data>` / `end` 再 `codecs.decode(..., "uu")` 只能解出一首诗；改为直接用标准 uuencode 解码器解整份文档，得到的内容与官方解码结果只差若干被插入的单字符，用 Python `difflib.Differ` 逐行比对、收集以 `+` 开头的行去掉 `+` 和空格，拼起来就是 flag。

## 原理

- **文件格式识别**：`begin 666 <data>` … `end` 是 Unix uuencode 的起止标志（666 为文件权限位，`<data>` 为占位文件名；Python 的 `codecs.decode(data, "uu")` 直接支持该头）。遇到「看起来像正文、但每行长度规律、首字符多为 M/其它大写字母」的文档，应先想到 uuencode。
- **官方脚本做了什么**：原题给出的关键代码是
  `for i in fin: data = "begin 666 <data>\n" + i + " \nend\n"; decode_data = decode(data.encode("ascii"), "uu")`，
  即把文档的每一行当作一条独立的 uuencode 数据重新包头解码，结果是一首正常的诗（不含 flag）。
- **直接解码为何不同**：把整份文档当作一个 uuencode 流用标准解码器（或在线 uuencode 解码工具）解码，得到的文本与上面那首诗基本一致，但在多处每行/几行里多出一个字符（如 `...world` 后多 `f`、`sweet.` 后多 `l`、`fight over it.` 后多 `g`、`hid it,` 后多 `{`、`easily.` 后多 `ST` 等），把这些「多出来的字符」按出现顺序连起来即 `flag{STegAn0grAPhy_w1tH_uUeNc0DE_I5_50_fu...`。
- **差异提取**：原文做法是把诗的「干净文本」与直接 uuencode 解码结果分别放进字符串 `a`、`b`（都先去掉换行），用 `difflib.Differ().compare(a, b)`，输出行中 `+ ` 开头的就是 b 多出来的字符，删掉 `+` 与空格后拼接即为 flag。
- **为什么能成立**：隐写方把 flag 的每个字符插进正常文本的行内，再用 uuencode 重新编码成文档；官方解码脚本与标准整段解码在处理这类被插入字符的行时结果不同（原文未解释具体原因，推测与 uuencode 每行首字符表示的长度字节及行尾部字符处理差异有关），于是「两种解码的差异」恰好暴露了插入的字符。
- **来源提醒**：`begin 666` 来自 Unix `uuencode`，不是 base64；先搜索关键字确认格式再选解码器，比盲猜编码更稳。

## 触发条件

- CTF Misc/取证题目给出一个文本/文档，内容以 `begin 666` 开头，或给出一段 `codecs.decode(..., "uu")` 的官方脚本。
- 官方脚本能解出「正常内容」但得不到 flag，说明存在第二种解码路径或差异隐藏在解码结果里。
- 已能拿到「干净原文」与「可疑解码结果」两份文本，可用 difflib 或手工比对。

## 利用步骤

1. 打开题目给的文档，头部看到 `begin 666 <data>`、结尾 `end`，确认是 UUencode。
2. 按官方 Python 代码逐行 `decode(..., "uu")` 得到一首诗（干净文本，作为 `a`）。
3. 用标准 uuencode 解码器（`codecs.decode(整个文件, "uu")`、`uudecode` 命令或在线工具）直接解整份文档，得到文本 `b`。
4. 肉眼或脚本对比 `a` 与 `b`：`a=a.replace("\n","")`、`b` 同理；用 `difflib.Differ().compare(a,b)`，收集 `line[0]=='+'` 的行，`replace("+","").replace(" ","")` 拼接即得 flag。
5. 校验 flag 格式（如 `flag{...}`）。若直接解码结果里坐标错位，可改回逐行比对（对每行分别比较再拼差异）。

## PoC

原文核心（Python 2.7）：

```python
# coding:utf-8
import difflib
flag = ""
a = '''<官方脚本解出的诗歌全文，此处省略>'''
b = "<标准 uuencode 解码整份文档得到的文本>"
a = a.replace("\n", "")
d = difflib.Differ()
diff = list(d.compare(a, b))
for line in diff:
    if line[0] == '+':
        flag += line
flag = flag.replace("+", "").replace(" ", "")
print flag
```

输出：

```text
flag{STegAn0grAPhy_w1tH_uUeNc0DE_I5_50_fu...
```

（原文截图仅显示到 `...I5_50_fu`，后续字符被窗口截断。）

差异示意（`b` 中比 `a` 多出的字符）：

```text
...in this world f that no one has ever seen before. ... gentle and sweet. l Maybe ...
...everyone would fight over it. g That is why the world hid it, { so that ...
```

## 变体与关联

- 其它文本隐写/差异类：[[ctf-misc-text-diff-ord-delta-flag]]、[[ctf-misc-first-last-char-line-stego]]、[[ctf-misc-base64-padding-bit-stego-recover]]。
- 变体：直接 `uudecode -o out.txt file`；用 `binascii.a2b_uu` 逐行解码；两种解码输出长度不同时按行 difflib，长度相同但字符替换时则收集 `-` 行与 `+` 行做替换关系。
- 其它以 `begin 666` 开头的文件也可能是邮件附件/老式新闻组编码，注意区分「真 uuencode 文件」与「被藏字的文本」。

## 检测与防御

- 这是 CTF 解题技巧，无通用防御；蓝队视角可把异常 `begin 666` 文本附件当作可疑编码内容做沙箱/解码审计。
- 避免依赖单一解码脚本的结果：同时试标准解码器与官方脚本，比较输出差异。
