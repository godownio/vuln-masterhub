---
id: ctf-reverse-pyo-decompile-sqrt-per-char-random-multiplier-infer
title: pyo 反编译还原逐字符开方公式加密：用 flag 末尾 '}' 与密文末值确定 randint 乘数，再按字符集建表逆推
type: scenario
domain: ctf
path: ctf/reverse
technique: pyo-sqrt-formula-random-multiplier-lookup-inversion
tags:
- ctf
- reverse
- python
- pyo
- uncompyle6
- per-char
- lookup-table
- random-parameter
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1261
  verified_at: '2026-12-14T17:11:52+08:00'
  notes: 已对照原文与图10核对：uncompyle6 反编译 pyo、逐字符开方公式、randint(65,max(b))*255 乘数推断一致；本地复算 randint=102 为 }→80 的唯一解，R/9、A/z、F//、J/f、L/4、Q/n、W/u 撞值及密文数组与明文加密结果全部吻合。未验证点：未复跑 uncompyle6 反编译。frontmatter 无 sources/source_url。
url: /docs/ctf/reverse/ctf-reverse-pyo-decompile-sqrt-per-char-random-multiplier-infer/
draft: false
kb_aliases:
- uncompyle6 反编译 pyo
- 逐字符开方公式加密
- randint 乘数推断
- 已知 flag 格式确定随机参数
- 字符集建表反查密文
---

## 一句话结论

拿到 `.pyo` 先用 `uncompyle6` 反编译出源码，确认加密是逐字符公式 `int(floor((a+b[i])/2 + sqrt(a*b[i])) % 255)`、唯一未知量是全局随机乘数 `a = randint(65, max(b))*255`；利用 flag 以 `}`（ASCII 125）为最大字符、且密文最后一个值已知，可反推出 `randint` 返回 102 即 `a=102*255`，随后对候选字符集逐字符计算密文值建立映射，反查 `flag.enc` 得到明文。

## 原理

- **pyo 可反编译**：Python 2.7 的 `.pyo` 是优化字节码，`uncompyle6 encrypt.pyo` 能还原出带下划线混淆的源码，暴露公式与随机数用法。
- **公式逐字符独立**：输出第 i 个值只依赖 `b[i]=ord(flag[i])` 与全局 `a`；且 `(a+b)/2 + sqrt(a*b) = (sqrt(a)+sqrt(b))²/2`，在取模前对 b 单调递增；但 `% 255` 会发生回绕，不同字符可能撞到同一密文值（实测 `R` 与 `9` 均为 226，另有 A/z、F//、J/f、L/4、Q/n、W/u 等撞值），建表时必须保留候选集合、按 flag 格式与可读性消歧。
- **未知量可被结构约束钉死**：`a = randint(65, max(b))*255`，`max(b)` 是 flag 中最大字符的 ASCII；flag 以 `}` 结尾且 `}` 是字符集内最大 ASCII（125），再结合密文末值（对应 `}` 的输出），可唯一确定随机乘数为 102，即 `a=102*255=26010`。
- **建表反查**：确定 a 后，对候选字符集（大小写字母、数字、`+/{}` 等）逐个套公式得到“密文值→明文字符候选”映射；把 `flag.enc` 的每个十进制值查表，撞值处按 flag 格式/可读性消歧后还原明文。
- **为什么成立**：随机数只影响全局乘数且取值范围小（65–125），一旦被已知格式字符约束，整个映射就固定；逐字符独立的变换使查表等价于解密。

## 触发条件

- 题目提供 `.pyo`/`.pyc` 与加密后的密文（如空格分隔的十进制数组）。
- 加密对每个字符独立、含一个或少量全局随机参数。
- 已知 flag 格式（前缀/后缀/字符集），可用于约束未知参数。

## 利用步骤

1. `uncompyle6 encrypt.pyo > encrypt.py`（或按版本用 decompyle3 等）还原源码，梳理加密公式与随机参数。
2. 确认 `a = randint(65, max(b))*255`、`max(b)=ord('}')=125`，用密文末值（对应 `}`）解出 `randint` 返回 102，得 `a=102*255`。
3. 对字符集 `A-Za-z0-9+/{}` 逐字符计算 `int(floor((a+ord(c))/2 + sqrt(a*ord(c))) % 255)`，建立 `密文值→字符候选` 字典（注意取模回绕导致的撞值）。
4. 读取 `flag.enc` 的每个十进制值，查表得到候选字符；撞值（如 226→R/9）按 flag 格式与可读性消歧后拼接明文。
5. 若末值对应关系不唯一，枚举 randint 候选值（65–125），用已知前缀/后缀校验选出正确 a。

## PoC

```python
from math import floor, sqrt
from collections import defaultdict
table = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/{}'
a = 102 * 255
cand = defaultdict(list)
for ch in table:
    v = int(floor((a + ord(ch)) / 2 + sqrt(a * ord(ch))) % 255)
    cand[v].append(ch)
enc = [57, 183, 124, 9, 149, 65, 245, 166, 175, 1, 226, 106, 216, 132, 224, 208, 139, 1, 188, 224, 9, 235, 106, 149, 141, 80]
# 每个密文值可能对应多个字符（如 226 -> R/9），按 flag 格式与语义从候选中选择
print(['/'.join(cand[v]) for v in enc])
```

## 变体与关联

- 若变换为位反转/XOR 等逐字符独立变换，可直接建表反查，见 [[ctf-reverse-per-char-transform-lookup-table-brute]]。
- pyc/pyo 反编译失败时可用 `pycdc` 或从字节码常量表恢复，见 [[ctf-reverse-pyc-pycdc-fail-uncompyle6-module-constant-extract]]。
- 随机参数更多时，用已知格式字符做约束求解或枚举，而不是硬猜。

## 检测与防御

- 出题/实现侧：不要用单一随机乘数做可逆变换；加入逐字符随机盐、完整哈希或 HMAC，使离线建表失效。
- 逆向侧：优先寻找已知格式字符与密文的结构对应关系，把未知随机量压缩到可枚举范围。
