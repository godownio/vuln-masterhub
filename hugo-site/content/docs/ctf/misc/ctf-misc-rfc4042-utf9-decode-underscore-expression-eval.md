---
id: ctf-misc-rfc4042-utf9-decode-underscore-expression-eval
title: RFC 4042 UTF-9 文件解码 + 下划线计数映射 1–9 的混淆算术表达式求值：hex→a2b_hex 还原明文
type: scenario
domain: ctf
path: ctf/misc
technique: utf9-rfc4042-decode-underscore-arithmetic-expression-eval
tags:
- ctf
- misc
- encoding
- utf9
- rfc4042
- python
- obfuscation
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1429
  verified_at: '2026-12-20T14:57:51+08:00'
  notes: 已对照原文核对：utf9 解码、下划线变量 1–9、hex(a)[2:][:-1] 与 a2b_hex 流程跟原文脚本一致，hex 复算通过；未在 Python2 环境实测 utf9 库
url: /docs/ctf/misc/ctf-misc-rfc4042-utf9-decode-underscore-expression-eval/
draft: false
kb_aliases:
- RFC 4042
- UTF-9 解码
- utf9 库
- 下划线 表达式 混淆
- 下划线个数映射数字
---

## 一句话结论

文件名或题面提示 `rfc4042`（或 `utf9`）时，附件内容不是普通文本而是 RFC 4042 定义的 UTF-9 编码：用 Python 2 的 `utf9.utf9decode()` 解码后得到一段由下划线变量（`_`=1、`__`=2 … `_________`=9）和 `+ - * / % ** //` 组成的算术表达式；按变量名长度定义好 1–9 后 `eval` 得整数，取 `hex(a)[2:][:-1]`（Python 2 的 long 带末尾 `L`）再 `binascii.a2b_hex()` 即还原明文（示例 `key{I_4m-k3y}`）。

## 原理

- RFC 4042（2005-04-01 发布的玩笑 RFC）定义了 UTF-9 / UTF-18 这种“Unicode 变换格式”，并非日常的 UTF-8 类标准编码；文件名或题面出现 `rfc4042`/`utf9` 就是编码提示。
- 解码方式：原文在 Python 2.7 下安装第三方 `utf9` 包，`utf9.utf9decode(s)` 把 UTF-9 文本还原为 Unicode 字符串；文章强调直接读文件解码，避免复制粘贴破坏编码格式。
- 解码结果是 Python 算术表达式：标识符由连续下划线组成，长度 1–9 对应数字 1–9（`_`=1、`__`=2、…、`_________`=9）；运算符含 `+ - * / % ** //`（Python 2 中 `/` 为整除）。
- 求值得到整数 `a`；`hex(a)` 在 Python 2 对 long 输出形如 `0x...L`，`[2:]` 去掉 `0x`、`[:-1]` 去掉末尾 `L`，再用 `binascii.a2b_hex()` 把每两位十六进制还原为 ASCII。示例结果 0x6b65797b495f346d2d6b33797d → `key{I_4m-k3y}`。

## 触发条件

- 附件文件名/题面包含 `rfc4042`、`utf9` 等字样，或内容是常规编码无法解释的文本；
- UTF-9 解码后是仅由 `_`、运算符、括号（可无显式数字）组成的表达式；
- 下划线长度连续分布在 1..9 之间。

## 利用步骤

1. 按文件名提示识别 UTF-9；用 Python 2.7 + utf9 库直接读整个文件解码（不要复制粘贴）。
2. 观察表达式只含下划线与运算符 → 下划线个数即 1..9，在求值命名空间里定义 `_ = 1`, `__ = 2`, …, `_________ = 9`。
3. `eval` 表达式得整数 a（在 Python 2 下运行以保留整数除法与 long 的 `L` 行为；Python 3 下应改用 `hex(a)[2:]` 并把 `/` 视为整除问题处理）。
4. `hex(a)[2:][:-1]` 得十六进制串；`binascii.a2b_hex` 得明文字符串。

## PoC

```python
# 步骤 1（Python 2.7；utf9 为第三方包，需先安装）
import utf9
expr = utf9.utf9decode(open('flag_is_here_rfc4042', 'r').read())
open('expr.txt', 'w').write(expr)      # 直接读文件解码，避免粘贴破坏格式
```

```python
# 步骤 2-4（Python 2.7；文章把 1..9 手工写死）
import binascii
_ = 1; __ = 2; ___ = 3; ____ = 4; _____ = 5
______ = 6; _______ = 7; ________ = 8; _________ = 9
expr = open('expr.txt').read()
a = eval(expr)
h = hex(a)[2:][:-1]          # py2: '0x....L' -> 去掉 0x 与末尾 L；py3 用 hex(a)[2:]
print(binascii.a2b_hex(h))   # key{I_4m-k3y}
```

## 变体与关联

- 只在 Python 3 下复现时：`eval` 的 `/` 会变成真除法使结果非整数——应把 `/` 换成 `//` 或坚持用 Python 2。
- 下划线长度也可映射到其他数（如 0..8 或 ASCII 码），判据是表达式能算出整数且 hex 转 ASCII 可打印。
- 其他“怪异编码”提示：`utf-7`、`uuencode`、`xxencode` 等，同样先按提示找对应解码器。
- 边界：不要把 UTF-9 与 UTF-8/UTF-16 混淆；hex 串长度必须为偶数且解出可打印 ASCII，否则说明数字映射错了。

## 检测与防御

- 识别：文件名/提示出现 rfc4042 或文本形态异常且带 `utf9` 字样。
- 防御：出题可再叠一层编码；UTF-9 是玩笑 RFC，实际系统不会使用，无防御需求。
