---
id: ctf-reverse-vbscript-chr-dropper-translate-patch-output
title: VBS 字符算术 dropper + 凯撒/Base64 校验：正则改写 VB 语法为 Python 跑出下层脚本，再把比较语句改为输出
type: scenario
domain: ctf
path: ctf/reverse
technique: vbscript-chr-dropper-translate-patch-output
tags:
- ctf
- reverse
- vbscript
- script
- caesar
- base64
- patch
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1126
  verified_at: '2026-12-13T06:42:07+08:00'
  notes: 已对照原文全文与2张图片核对：Chr算术dropper+凯撒(偏移26-qwfe=12)+MSXML2/ADODB Base64正向比较与改比较为MsgBox输出均与原文一致，img01为joyVBS运行结果、img02为Rafflesia换表Base64；已注明第一层原文仅展示正则改写后的print(chr())形式；无比赛名/来源泄漏；exec与Rafflesia由既有卡覆盖，判定成立；未复跑PoC
url: /docs/ctf/reverse/ctf-reverse-vbscript-chr-dropper-translate-patch-output/
draft: false
kb_aliases:
- VBScript 转 Python
- VBS 脚本逆向
- Chr 算术拼接隐藏脚本
- MsgBox 比较改输出
- ADODB.Stream Base64 解码
---

## 一句话结论

解释型脚本（.vbs）校验题不必手工逆运算：脚本本身明文可读，把 VB 语法正则改写为 Python 后直接执行，就能让脚本自己还原出被 Chr 算术字符拼出的下一层源码；最后一层若是"凯撒位移 + Base64 解码后与输入比较"，把 `If flag = ...` 比较改为 `MsgBox ...` 输出再运行，即可拿到明文。

## 原理

- **脚本载体无编译屏障**：VBScript 是纯文本运行的，校验逻辑、常量密文、解密函数全部以源码形式给出。正向校验"计算期望值再与输入比较"意味着期望值在本地一定可求，分析者不需要逆向密码本身，只需让程序把比较前的值暴露出来。
- **字符算术 dropper**：第一层源码把下一层脚本逐字符写成字符码算术表达式拼接（原文展示的是正则改写后的 `print(chr(1646-1569), end='')` 形式，原文未展示 VBS 原始写法），运行时才还原字符串。把 `chr(a-b)` 内的四则运算直接求值，或把整段语法批量翻译成 Python 后执行，即可离线还原出下层脚本，不必逐字符手算。
- **VB 语法翻译要点**：`Function ... End Function` → `def`；`Dim` 声明可删；`Mid(str,i,1)` 是 1-based，Python 取 `str[i-1]`；`Len` → `len`；`Mod` → `%`（注意 VBScript 的 `Mod` 结果符号随被除数，Python `%` 恒非负，位移量为负时需手动仿真）；`&` 是字符串拼接；`Asc/Chr` 与 `ord/chr` 对应；`MsgBox/InputBox` 换成 `print/input`。
- **VBS 的 Base64 惯用法**：`CreateObject("MSXML2.DOMDocument")` 创建元素并设 `dataType = "bin.base64"`、`text = 密文`，再经 `ADODB.Stream`（先 Type=1 二进制写入 `elem.nodeTypedValue`，再 Type=2 以 `Charset="utf-8"` 读出文本）得到解码结果。等价于 `base64.b64decode(密文).decode("utf-8")`，翻译时整体替换即可。
- **凯撒变体**：校验串先做字母表内位移（`chr((ord(c)-ord('A')+offset) % 26 + ord('A'))`，大小写分别处理，非字母原样保留），偏移量常由前面的算术表达式给出（如 `26-qwfe`）；因为期望值 = `Base64Decode(Caesar(密文, offset))`，直接按同一表达式正算一次即可，不需要猜"加密还是解密"。
- **为什么改比较为输出最省事**：比较两侧都已在脚本内自洽，重写 `If flag = f(x) Then ...` 为 `print(f(x))` 只改一行，避免手工重现 Base64/大小写/1-based 下标等细节时引入偏差。

## 触发条件

- 样本为 `.vbs`/`.vbe` 等脚本文件或脚本片段，含 `MsgBox`、`InputBox`、`Function`、`CreateObject` 等特征。
- 脚本内出现大量 `Chr(...)`/字符码算术拼接，或存在 `If <input> = <计算式> Then` 形式的正向比较。
- `MSXML2.DOMDocument` + `ADODB.Stream` 组合出现，基本可断定在脚本内做 Base64 编解码。
- 本地有 cscript/wscript（Windows）可直接运行；无 Windows 环境时按语法翻译为 Python 离线执行。

## 利用步骤

1. 通读脚本，区分"生成/还原下层文本"的代码与"校验比较"的代码；确认密文常量与偏移量表达式。
2. 用正则做最小语法转换（Function/End Function、Dim、Mid、Len、Mod、&、MsgBox），把脚本改写成可运行的 Python；`Chr(算术表达式)` 可直接求值。
3. 运行第一层，得到第二层源码（常见是真正含解密函数的脚本）。
4. 在第二层中定位比较语句 `If flag = Base64Decode(Caesar(cipher, off))`，把比较分支改为输出该表达式的值，或按第 1 步的翻译在 Python 中直接调用改写后的 `caesar` + `base64.b64decode`。
5. 用结果格式（前缀、字符集）自检；如需验证，可在隔离虚拟机中把改好的脚本用 `cscript //nologo` 跑一遍原样复核。

## PoC

```python
import base64

def caesar(s, off):
    # 对应 VBS: Asc("A") + (Asc(c)-Asc("A")+off) Mod 26，大小写分开处理
    out = []
    for ch in s:
        if "A" <= ch <= "Z":
            out.append(chr((ord(ch) - ord("A") + off) % 26 + ord("A")))
        elif "a" <= ch <= "z":
            out.append(chr((ord(ch) - ord("a") + off) % 26 + ord("a")))
        else:
            out.append(ch)
    return "".join(out)

cipher = "<脚本内的长 Base64 字符串>"   # 对应 wefbuwiue 一类常量
off = 26 - (9 + 2 + 2 + 1)             # 偏移量按脚本内算术表达式照抄
print(base64.b64decode(caesar(cipher, off)).decode("utf-8"))
```

```text
VBS 等价改法（原脚本最后一行）：
If flag = Base64Decode(Caesar(s, 26-qwfe)) Then  ->  MsgBox Base64Decode(Caesar(s, 26-qwfe))
```

## 变体与关联

- 同类脚本 dropper 换语言：JS/VBA 版本同样可以"翻译 + patch 输出"；VBA 宏提取与分析见 [[ctf-reverse-docm-vba-certutil-decode-shift-xor-check]]。
- 比较逻辑 patch 的通用思路见 [[ctf-reverse-python-str-eq-monkey-patch-comparison-log]]（Python 层把 `==` 换成记录型函数）。
- 若校验层改为换表 Base64、输出异或等变体，见 [[ctf-reverse-base64-custom-table-then-repeating-xor]]、[[ctf-reverse-base64-table-index-mutation]]。
- 边界：脚本用 `Execute`/`Eval` 动态执行或强混淆（多轮 Chr + 字符串反转）时，逐层"翻译-运行"仍然可行，但每层都要先确认无破坏性操作再执行；偏移量为负时注意 VBScript `Mod` 与 Python `%` 的符号差异。

## 检测与防御

- 检测（分析视角）：`.vbs`/`.vbe` 中出现 `Chr(` 算术拼接、`MSXML2.DOMDocument` + `ADODB.Stream`、`InputBox` 比较分支，即典型的脚本校验/释放器结构；可直接静态翻译，不必依赖 Windows 执行。
- 防御（实现视角）：脚本明文即源码，把解密逻辑放在脚本里等于把答案交给分析者；需要保密时应使用服务端校验或带密钥签名的校验，而不是本地"计算期望值再比较"。
- 安全注意：还原出的脚本属于不可信代码，执行前放入隔离环境，避免 `CreateObject` 创建的网络/文件对象产生副作用。
