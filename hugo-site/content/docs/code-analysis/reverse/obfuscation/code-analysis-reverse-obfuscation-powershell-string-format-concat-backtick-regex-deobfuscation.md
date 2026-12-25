---
id: code-analysis-reverse-obfuscation-powershell-string-format-concat-backtick-regex-deobfuscation
title: PowerShell 反引号 + -f 格式化占位重排 + 字符串拼接三重混淆的 Python 正则自动化去混淆
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: powershell-string-format-concat-backtick-regex-auto-deobfuscation
tags:
- powershell
- obfuscation
- deobfuscation
- malware-analysis
- regex
- python
- defense-evasion
- windows
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1371
  verified_at: '2026-12-18T17:43:44+08:00'
  notes: 已对照原文全文核对：三种字符串混淆（反引号标识符、-f/-F 占位重排、括号内 + 拼接）示例、各正则（含 (-[fF])(?=[^\w]) 前瞻与括号内拼接正则）与完整 Python3 去混淆脚本、样本统计（8634/1963/51/10648，2763 行约 368KB）均一致；dedup top 候选为带 -replace/Base64 的人工分层还原卡，机制与场景不同，append_scenario 理由成立。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-powershell-string-format-concat-backtick-regex-deobfuscation/
draft: false
kb_aliases:
- PowerShell 字符串格式化去混淆
- PowerShell 自动去混淆脚本
- -f 格式化占位重排还原
- 反引号标识符清除
- 字符串拼接自动合并
- 格式化字符串混淆自动化还原
---

## 一句话结论

恶意 PowerShell 脚本把三种字符串级混淆叠在一起——标识符中插反引号（`iN`Vok`e-r...`）、用 `-f/-F` 格式化运算符按乱序占位符重排片段（`"{7}{2}...{8}" -f 'mAR','opse',...` 还原成 `System.Runtime.InteropServices.MarshalAsAttribute`，`&("{0}{2}{1}"-f 'sE','-iTeM','T')` 还原成 `&("sET-iTeM")`）、括号内 `+` 拼接字面量（`("VaRIA"+"BLE"+":Rb"+"h0")` 还原成 `"VaRIABLE:Rbh0"`）——用一段 Python 3 逐行正则脚本即可批量自动还原（先去反引号，再按索引 join 格式化串、删 `-f/-F` 标志、合并括号内拼接串），把不可读样本恢复成可审计的代码。

## 原理

- **反引号标识符混淆**：PowerShell 中反引号是转义/忽略字符，写在变量名或命令名里不影响语义。样本把函数名写成 `iN`VokE`-r`F`BuxmE`HAEmZbhI`，实际等价于 `iNVoke-rFBuxmEHAEmZbhI`。它既打断基于明文关键字/命令名的静态检测，也让分析者无法直接重命名变量或函数。
- **`-f` 格式化占位重排**：PowerShell 的格式运算符 `-f` 按格式串里 `{n}` 的索引顺序，从右侧数组取对应元素拼出结果。样本大量使用形如
  `$I7KUHX = [tYpe]("{7}{2}{5}{10}{13}{1}{4}{9}{14}{12}{0}{3}{11}{6}{8}"-f 'mAR','opse','yst','sh','R','eM.RuNti','T','S','E','v','ME.','ALAsATtrIbu','ces.','intEr','I')`
  的表达式重构类型名 `System.Runtime.InteropServices.MarshalAsAttribute`；同样的形式还用于动态命令调用 `&("{0}{2}{1}"-f 'sE','-iTeM','T')`（即 `&("sET-iTeM")`）和类型名 `[tyPe]("{1}{0}" -f '32','INT')`（即 `INT32`）、`[tYpE]("{1}{0}"-f'R','uIntpt')`（即 `uIntptR`）。敏感词（`Invoke-`、`Set-Item`、`System.Runtime.InteropServices`、`BitConverter`、`Reflection.Emit.AssemblyBuilderAccess` 等）在源码里被拆成单引号小片段，明文关键字/类型名规则全部落空；`-f` 与 `-F` 混用，前后可能带任意空白。
- **字符串拼接混淆**：括号内用 `+` 拼接字面量，样本里主要用于变量名/驱动路径，如 `("VaRIA"+"BLE"+":Rb"+"h0")`（→ `VaRIABLE:Rbh0`）、`("Va"+"RI"+"ABL"+"E:Rbh"+"0")`（→ `VaRIABLE:Rbh0`）以及 `("V"+"Ari"+"Ab"+"LE:cF84")`（→ `VAriAbLE:cF84`）。PowerShell 运行时才把片段相加，源码中看不到完整变量名，阻碍文本替换与重构。
- **为什么能用正则自动化**：三类混淆都是单行内的局部文本模式，与语义无关——反引号可全局删除；格式化表达式总是“双引号包住的若干 `{数字}` + 可选空白 + `-f`/`-F` + 可选空白 + 若干单引号字面量”；拼接串总是“左括号 + 双引号包住的字符 + `+` 连接 + 右括号”。因此逐行做模式匹配与字符串替换即可还原，不需要执行样本或依赖 PowerShell 运行时。
- **边界细节**：不能把行里的 `-f`/`-F` 一律删除，否则会误伤 `-FunctionNamePtr` 这类以 `-F` 开头的参数名；需用前瞻断言只删除后面不是 `\w` 的格式标志（`(-[fF])(?=[^\w])`）。格式化串按索引 `{(\d+)}` 取 int 列表、按 `'([^']+?)'` 取字面量数组，再 `"".join(strings[i] for i in indices)` 还原。
- **效果**：对样本（2763 行、约 368 KB 的混淆 PowerShell）脚本统计共删除 8634 个反引号、还原 1963 个格式化串、合并 51 个拼接变量，合计 10648 次修改；还原后即可直接阅读 `[type]` 反射取 .NET 类型、`Set-Item`/`Set-Variable` 赋值、`BitConverter`、`System.Reflection.Emit.AssemblyBuilderAccess` 等真实调用链，并可继续做下一步分析或写检测规则。

## 触发条件

- 拿到的是 PowerShell 文本样本（初始脚本或解码后的下一阶段脚本），其中大量出现：标识符内反引号、`"{n}{m}..." -f/-F '片段','片段'` 形式、括号内 `"..."+"..."` 拼接。
- 分析机有 Python 3，仅做离线文本处理；不要求执行样本，也不依赖 Windows/PowerShell 环境。
- 只适用于“字面量级”混淆；若字符串由运行时函数调用、环境变量读取、加密/编码函数或随机数生成，则静态正则无法覆盖，需要动态调试或仿真。

## 利用步骤

1. 混淆侧构造：把要隐藏的命令名、类型名拆成多段单引号字符串，打乱顺序写成 `"{n}..." -f '片段',...`，并放在 `&(...)`（调用命令）或 `[type](...)`（解析类型）里；在变量/函数标识符中插入反引号；变量名用括号 + `+` 拼接生成。
2. 分析侧逐行读入脚本，`line.replace("`", "")` 清掉所有反引号并计数。
3. 用 `"((?:\{\d+\})+)"\s*-[fF]\s*((?:'.*?',?)+)` 找出格式化表达式，`{(\d+)}` 取索引、`'([^']+?)'` 取片段，按索引 join 出结果，替换格式串并从行中删除片段列表。
4. 用 `(-[fF])(?=[^\w])` 删除残留的 `-f`/`-F` 格式标志（保留 `-FunctionNamePtr` 这类标识符的一部分）。
5. 用 `(?<=\()"(?=[^)]+\+[^)]+\))(?:[^{}\-)]+)"(?=\))` 找出括号内拼接串，去掉 `"`、`+` 和空格后重新包双引号并替换。
6. 把处理后的行写入新文件，打印三类替换计数；对还原结果继续做反射调用链分析、IoC 提取或作为检测规则素材。

## PoC

```python
import re

src = open('obfuscated.ps1', encoding='utf-8', errors='ignore').readlines()
out, n_tick, n_fmt, n_var = '', 0, 0, 0

FMT    = re.compile(r'''"((?:\{\d+\})+)"\s*-[fF]\s*((?:'.*?',?)+)''')
IDX    = re.compile(r'\{(\d+)\}')
STR    = re.compile(r"'([^']+?)'")
FLAG   = re.compile(r'(-[fF])(?=[^\w])')
CONCAT = re.compile(r'(?<=\()"(?=[^)]+\+[^)]+\))(?:[^{}\-)]+)"(?=\))')

for line in src:
    n_tick += line.count('`')
    line = line.replace('`', '')                       # 1) 去反引号
    for fmt, strs in FMT.findall(line):                # 2) 解 -f 占位重排
        idx = [int(i) for i in IDX.findall(fmt)]
        parts = STR.findall(strs)
        line = line.replace(fmt, ''.join(parts[i] for i in idx), 1)
        line = line.replace(strs, '', 1)
        n_fmt += 1
    for flag in FLAG.findall(line):                    # 3) 只删作为格式标志的 -f/-F
        line = line.replace(flag, '')
    for cand in CONCAT.findall(line):                  # 4) 合并括号内字符串拼接
        merged = '"' + cand.replace('"', '').replace('+', '').replace(' ', '') + '"'
        line = line.replace(cand, merged, 1)
        n_var += 1
    out += line

open('deobfuscated.ps1', 'w', encoding='utf-8').write(out)
print(n_tick, n_fmt, n_var, n_tick + n_fmt + n_var)
# 样本实测：8634 反引号 / 1963 格式化串 / 51 拼接变量 / 合计 10648 次修改
```

去混淆前后对照（摘录）：

```powershell
# 去混淆前
$I7KUHX = [tYpe]("{7}{2}{5}{10}{13}{1}{4}{9}{14}{12}{0}{3}{11}{6}{8}"-f 'mAR','opse','yst','sh','R','eM.RuNti','T','S','E','v','ME.','ALAsATtrIbu','ces.','intEr','I')
&("{0}{2}{1}"-f'sE','-iTeM','T')
("VaRIA"+"BLE"+":Rb"+"h0") ([TYPe]("{0}{1}"-F 'bO','ol'))
$7eq = [tyPe]("{1}{0}" -f '32','INT')
function iN`VokE`-r`F`BuxmE`HAEmZbhI

# 去混淆后
$I7KUHX = [tYpe]("SysteM.RuNtiME.intEropseRvIces.mARshALAsATtrIbuTE")
&("sET-iTeM")
("VaRIABLE:Rbh0") ([TYPe]("bOol"))
$7eq = [tyPe]("INT32")
function iNVoke-rFBuxmEHAEmZbhI
```

## 变体与关联

- 关联：[[code-analysis-reverse-obfuscation-powershell-braced-variable-format-reorder]]（同类 PowerShell 多层混淆：`${...}` 花括号变量名伪装 + `-f` 占位重排 + `-replace` 标记替换 + `[CHaR]`，侧重人工按层还原顺序）。
- 关联：[[code-analysis-reverse-obfuscation-powershell-string-insert-replace-webclient-assembly-load]]（固定串插入 + `Replace` 还原 URL 后 `Assembly.Load` 内存加载）、[[code-analysis-reverse-obfuscation-powershell-integer-array-scriptblock]]（整数数组 + ScriptBlock）、[[code-analysis-reverse-obfuscation-powershell-envsubstr-index-reorder-deflate-reverse]]（`$env` 路径截取 + 索引重排 + Deflate）。
- 变体：格式化运算符可换 `-join`、`[string]::Concat`、`.Substring`、数组索引；片段可用 `+` 与其他行内表达式混合；反引号也可用 `^` 转义（cmd）或花括号变量名代替。
- 变体：去混淆工具可从“逐行正则替换”升级为 PowerShell AST 解析（`System.Management.Automation.Language.Parser`）或词法扫描，以处理跨行拼接与嵌套表达式；配合 `-f` 求值或常量折叠可覆盖更多样本。
- 注意：同一行内多个 `-f` 表达式时需循环替换或用 `re.sub` 回调（按匹配逐个求值），避免只替换首个；`-f` 的格式片段里若带 `,` 或转义单引号需相应调整 `'([^']+?)'`。

## 检测与防御

- **检测**：PowerShell 脚本块日志（4104）/AMSI/文件扫描中关注同一脚本同时出现大量反引号标识符、`"{数字}{数字}..." -f` 或 `-F` 格式化表达式、`&("..." -f ...)`/`[type]("..." -f ...)` 动态调用形式、括号内 `"..."+"..."` 拼接变量名；可离线正则统计 `\{\d+\}` 与 `-[fF]\b` 命中数作启发式打分。
- **检测**：还原后重点看 `[type]("System.Reflection.Emit...")`、`[type]("System.Runtime.InteropServices.MarshalAsAttribute")`、`Set-Item`/`Set-Variable` 批量给变量赋值、`BitConverter`、`CallingConventions`、`Environment` 等反射/内存操作组合。
- **分析流程**：对混淆脚本先做静态反混淆再下结论，不要直接执行；保留每一层还原结果与原行号以便回溯；把去混淆脚本沉淀成可复用工具，对同族样本可批量处理。
- **防御**：开启 Script Block Logging、Module Logging、Transcription 与 AMSI，集中采集 4104 日志并对解码/去混淆后内容做规则匹配；启用 Constrained Language Mode 与 WDAC/AppLocker 限制 PowerShell 执行；对可疑的格式化串与花括号/反引号变量名做基于 AST 的检测而非纯关键字匹配。
