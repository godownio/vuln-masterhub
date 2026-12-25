---
id: code-analysis-reverse-obfuscation-python-chr-round-complex-string-dynamic-deobfuscation
title: Python 恶意模块字符串表达式混淆（''.join + chr(round(abs(复数))) 嵌套条件）与动态求值去混淆：正则抽取表达式、本机 Python 执行、回写源码
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: python-string-expression-chr-round-abs-complex-dynamic-deobfuscation
tags:
- obfuscation
- deobfuscation
- python
- malware-analysis
- string-obfuscation
- automation
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1132
  verified_at: '2026-12-13T07:56:19+08:00'
  notes: 已对照原文与图9/13/14/15核对chr(round(abs(复数)))混淆及去混淆脚本流程；未执行原文脚本
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-python-chr-round-complex-string-dynamic-deobfuscation/
draft: false
kb_aliases:
- chr(round(abs(...))) 字符串混淆
- Python 字符串动态解密
- 自动去混淆回写
- 表达式求值还原字符串
---

## 一句话结论

恶意 Python 模块把每个字符串常量替换成 `''.join([...])` 形式的表达式——列表的每个元素是一串嵌套条件：`i == round(abs(<复数>))` 时取 `chr(round(abs(<另一个复数>)))`，用复数模长与四舍五入把字符码藏进数学运算；去混淆无需逆推这些算术，直接用正则抽取每个 `''.join(...)` 表达式，拼成 `print(<表达式>)` 交给本机 Python 求值，再把输出字符串替换回源码，即可自动还原全部字符串、得到可读的恶意逻辑。

## 原理

- **混淆对象只是字符串常量**：函数名、控制流仍是明文 Python，可读性被大量 `round(abs(a + bj))` 表达式打断；这类表达式是合法 Python，求值结果确定，不依赖密钥或外部数据。
- **字符码藏进复数算术**：`chr(round(abs(x + yj)))` 给出目标字符码（`abs` 为复数模长 `sqrt(x²+y²)`，`round` 取整）；`i == round(abs(...))` 选择列表下标，`for i in range(<round(abs(...))>)` 决定长度。整个过程只是"算出字符码再 chr"，没有加密，属于表达式级混淆。
- **为什么动态求值最省力**：手工展开几十个字符的嵌套条件不可行；而这些表达式在目标解释器里可独立求值，所以提取后执行就能得到明文。原文用外部脚本（Go 编写）完成"正则匹配 → 写临时 `test.py`（首行依赖 + `print(表达式)`）→ 调 `python.exe` 执行 → 读 stdout → `strings.ReplaceAll` 回写"的闭环。
- **回写保持可读**：把整个表达式替换为单引号字符串后，模块恢复成普通 Python 代码，变量名/注释（若保留）不变，便于与原文 diff 和后续分析；原文截图展示了 main.py 去混淆前后的对比。
- **风险与前提**：表达式来自不可信样本，求值必须在隔离环境、受限解释器或直接人工审计表达式内容（只允许内置 `chr/round/abs/range/join`）后进行；版本差异会影响 `round` 的银行家舍入，需用与样本一致的 Python 3 版本。
- **适用面**：任何"字符串 → 可自求值表达式"的 Python 混淆（chr 拼接、base64 表达式、算术编码）都可套同一工作流；正则只需要按样本的表达式形态调整。

## 触发条件

- 拿到被混淆的 Python 恶意模块，字符串位置出现 `''.join([...])` 且内含 `chr(round(abs(<复数>)))` 一类结构；
- 本机有与样本兼容的 Python 3 解释器，表达式仅依赖内置函数（无第三方模块/全局变量）；
- 分析环境隔离（表达式求值等于运行样本中的代码片段）；
- 需要批量处理多个模块/多个字符串时收益最大。

## 利用步骤

1. 通读一条表达式，确认它只调用内置函数（`chr`/`round`/`abs`/`range`/`join`），无副作用、无外部依赖；
2. 用正则抽取全部表达式（原文匹配 `''.join(...)` 到 `)))]` 结尾的形态，例如 `''\.join\(.*?\)\)\)\]\)`）；
3. 把表达式写入临时脚本：首行放样本首行（混淆代码依赖的 import/变量定义），随后 `print(<表达式>)`，用本机 Python 执行并捕获 stdout；
4. 将源码中的表达式整体替换为输出字符串（保持引号转义），写回文件；
5. 复查语法与运行路径，确认还原后的模块可继续静态分析。

## PoC

以 Python 重写原文 Go 脚本的核心流程（示意；执行不可信表达式必须在隔离环境）：

```python
import re, subprocess, sys

path = "main.py"
src = open(path, encoding="utf-8", errors="ignore").read()
first_line = src.splitlines()[0]          # 混淆代码依赖的首行定义/import

pat = re.compile(r"''\.join\(.*?\)\)\)\]\)", re.S)
for expr in set(pat.findall(src)):
    probe = first_line + "\nprint(" + expr + ")"
    out = subprocess.check_output([sys.executable, "-c", probe],
                                  stderr=subprocess.DEVNULL).decode("utf-8", "ignore")
    src = src.replace(expr, repr(out.strip()))

open("main.deobfuscated.py", "w", encoding="utf-8").write(src)
```

还原后的代码即为普通 Python：字符串变量（C&C 地址、模块名单、黑名单关键字等）全部以明文出现，可直接继续分析。

## 变体与关联

- 同类字符串混淆还原：JS/VBS/HTA 的 `charcode` 拼接见 [[code-analysis-reverse-obfuscation-vbs-arithmetic-charcode-eval-split]]、[[code-analysis-reverse-obfuscation-jse-dropper-jscriptencode-unicode-dynamic-charcode-regex]]；IDAPython 批量 XOR 字符串还原见 [[code-analysis-reverse-obfuscation-idapython-decompile-feature-match-multi-string-xor-decrypt]]。
- Python 结构级混淆（AST 控制流平坦化、标识符重命名）与本卡的表达式级混淆互补，见 [[code-analysis-reverse-obfuscation-python-ast-control-flow-flattening]]、[[code-analysis-reverse-obfuscation-python-ast-identifier-attribute-rename]]。
- 变体：表达式可改用 `bytes([...]).decode()`、`base64.b64decode`、`int.to_bytes` 等形态；把 `print(表达式)` 改为 `repr()` 输出可避免不可见字符丢失。
- 边界：表达式若含副作用或依赖运行时全局变量，不能直接求值，需先补齐上下文或将求值放进样本的受限沙箱副本。

## 检测与防御

- 检测：Python 源码中出现密集的 `chr(round(abs(<复数>)))` 与 `''.join(` 嵌套条件；可用正则批量标记为"字符串表达式混淆"。
- 防御：供应链扫描对混淆源码直接拦截或转人工分析；限制用户目录下 `.py` 的执行；分析环节在断网隔离环境完成求值，防止表达式内藏恶意调用。
