---
id: code-analysis-reverse-obfuscation-vbs-execute-chr-arith-sink-replacement-dump
title: VBS Execute 包裹 Chr 算术表达式拼接的混淆：把执行入口替换为 Echo/MsgBox/写文件，运行时 dump 明文源码
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: vbs-execute-chr-arithmetic-sink-replacement-dynamic-dump
tags:
- obfuscation
- deobfuscation
- vbs
- vbscript
- wsh
- wscript
- cscript
- execute
- eval
- dynamic-analysis
- windows
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1122
  verified_at: '2026-12-13T05:32:56+08:00'
  notes: 已对照原文全文及43张图片核对；Execute 后 Chr 算术长串、defuscator.vbs、Echo/MsgBox/写文件替换点均与原文一致，RC4/MD5 案例仅作步骤示例，标题别名正文无比赛名
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-vbs-execute-chr-arith-sink-replacement-dump/
draft: false
kb_aliases:
- Execute 改为 wscript.echo
- VBS Chr 算术表达式拼接混淆
- defuscator.vbs 通用解混淆
- VBS 动态解混淆
- VBScript 脚本逆向
- Execute 改为写文件 dump 源码
---

## 一句话结论

VBS 混淆常把明文源码逐字符写成一条 `Chr(<算术表达式>) & Chr(<算术表达式>) & ...` 长表达式交给 `Execute` 执行，混淆只破坏静态可读性、不改变运行时语义；因此最省力的还原不是手工展开几百个 Chr，而是把执行入口换成输出入口——`Execute` 改为 `WScript.Echo`、`MsgBox(...)` 或 "写文件" 语句，脚本宿主会先求值表达式、再把得到的明文源码弹出或落盘；也可写一个通用 `defuscator.vbs`，定位文件中第一个 `Execute` 关键字并对其后表达式 `Eval` 后输出。

## 原理

- **VBS 的 `Execute` 接受一个字符串**：`Execute <表达式>` 会先对表达式求值得到语句文本，再交给解释器执行。`Chr(37 + 64) & Chr(69 - 4) & ...` 在运行时求值就是一段完整源码字符串；生成器把源码每个字符替换成等值的随机四则运算表达式（`+ - * /`，如 `Chr(846170/7358)`），再全部用 `&` 串起来。
- **混淆只影响静态阅读**：文件里看不到任何字符串字面量，关键字匹配类检测也失效；但解释器执行时必然先还原出完整明文源码。**还原逻辑与"执行器"是解耦的**：把 `Execute` 换成任意能接收字符串的输出函数（Echo/MsgBox/WriteLine），求值照常发生，结果不再进入执行器而是直接可见——这是动态解混淆的核心。
- **宿主差异**：`.vbs` 由 `wscript.exe`/`cscript.exe`（Windows Script Host）解释。`wscript` 下 `WScript.Echo` 弹窗显示、无法复制且长内容截断；`cscript` 走 stdout，可用 `cscript x.vbs > out.vbs` 重定向，适合长脚本。VBScript 虽已被微软标记弃用，Windows 11 仍可运行 WSH，攻击面仍在。
- **多层样本的迭代**：第一层 dump 出的明文里常见下一层 `Execute Base64Decode("<b64>")` 之类的结构，把这一层的 `Execute Base64Decode(x)` 同样替换为输出/写文件，即可再拿到一层明文，直到全部逻辑可读。
- **通用 defuscator 的思路**：读取目标文件全文，用 `InStr` 找第一个 `Execute`，`Mid` 取其后全部内容，`Eval` 求值后 `WScript.Echo` 输出；`cscript defuscator.vbs target.vbs > out.vbs` 一步拿到第一层明文。局限是只处理"单行、单个 Execute"的样本：多个 Execute 或 Execute 前还有其他语句时，取"其后全部内容"整体 Eval 会失败或漏内容，此时应按层手工替换 sink。

## 触发条件

- 样本为 VBS/VBScript（或 HTA/ASP 中的 VBScript 段），特征为一条超长的 `Chr(数字表达式) & Chr(数字表达式) & ...` 表达式，前面是 `Execute`（也可能是 `ExecuteGlobal`）；变量名随机、关键字大小写随机。
- 有可运行 WSH 的环境（分析不可信样本必须在隔离虚拟机/沙箱中进行）；不需要安装任何逆向工具，记事本 + cscript 即可。
- 样本未被截断，表达式完整；若是 `.vbe` 编码脚本需先解码为 `.vbs` 再套用本手法。

## 利用步骤

1. 记事本打开样本，搜索 `Execute`/`ExecuteGlobal`，确认其后是 `Chr(...) & Chr(...)` 形式的长表达式。
2. 首选**写文件法**（不受弹窗长度限制、内容可复制）：把 `Execute` 替换为一段 `Scripting.FileSystemObject` 创建 `decode.txt` 并 `WriteLine` 该表达式的语句，双击或 `cscript` 运行，得到完整明文源码。
3. 快速验证可用**弹窗/回声法**：`Execute` 改为 `MsgBox(表达式)` 或 `WScript.Echo 表达式`；短脚本够用，长脚本会被截断，不建议作为最终方案。
4. 也可不修改样本，编写通用 `defuscator.vbs`（InStr 定位 Execute → Mid 取后续 → Eval → Echo），`cscript defuscator.vbs target.vbs > out.vbs`；注意重定向文件开头混入的 cscript 版本 banner 两行要删掉。
5. 若 dump 结果里仍有 `Execute Base64Decode(...)` 等下一层包装，对其重复第 2 步（把每个 `execute base64Decode(x)` 替换为 `WriteLine base64Decode(x)` 并落盘），直到拿到全部可读逻辑。
6. 对最终明文做常规逆向：识别校验算法（如 MD5 比对常量、RC4 加解密、Caesar+Base64 等），把算法与常量照抄到 Python/CyberChef 复算；源码中形如 `offset = 26 - (9+2+2+1)` 的现算常量先按 VBS 语义求值再代入。

## PoC

最小样本与替换（示意）：

```vbscript
' 原始样本（混淆层）
Execute Chr(77) & Chr(115) & Chr(103) & Chr(66) & Chr(111) & Chr(120) & Chr(32) & Chr(34) & Chr(104) & Chr(105) & Chr(34)

' 替换 Execute 为写文件，运行后 decode.txt 即明文源码
Dim fso, f
Set fso = CreateObject("Scripting.FileSystemObject")
Set f = fso.CreateTextFile("decode.txt", True)
f.WriteLine Chr(77) & Chr(115) & Chr(103) & Chr(66) & Chr(111) & Chr(120) & Chr(32) & Chr(34) & Chr(104) & Chr(105) & Chr(34)
f.Close
```

通用 defuscator（思路最小化，非逐字照抄）：

```vbscript
' 用法: cscript defuscator.vbs target.vbs > out.vbs
Dim src, pos, expr
Set fso = CreateObject("Scripting.FileSystemObject")
src = fso.OpenTextFile(WScript.Arguments(0), 1).ReadAll
pos = InStr(1, src, "Execute", 1)
expr = Mid(src, pos + Len("Execute"))
WScript.Echo Eval(expr)
```

注意：`Eval` 在 defuscator 中执行的是"表达式求值"，只产出字符串；但对真实恶意样本，样本自身的解码逻辑可能带副作用（落地文件、调用 certutil 等），替换 sink 只去掉"执行最终载荷"这一步，其余副作用仍会发生，务必在隔离环境操作。

## 变体与关联

- 同思路的 JS 版本：Dean Edwards packer 把最外层 `eval` 改为输出、逐层执行还原明文 JS，见 [[code-analysis-reverse-obfuscation-dean-edwards-packer-nested-eval-unwrap]]。
- VBS 静态还原对照：wmiexec-Pro 式"算术表达式 + `chr(EVAL(分隔符))` + Split"结构可纯 Python 静态还原，不必运行样本，见 [[code-analysis-reverse-obfuscation-vbs-arithmetic-charcode-eval-split]]；本手法的 Chr 串直接拼接在 `Execute` 后，结构不同，动态 dump 更快。
- 其他脚本载体混淆：HTA VBScript 连字符填充见 [[code-analysis-reverse-obfuscation-hta-vbscript-hyphen-fill-string]]；BAT 变量替换、PowerShell 分层编码可分别套用"换 sink 输出"与"逐层解码"两种思路。
- 边界：表达式里若出现 VBS 特有语法（整除 `\`、取模 `Mod`、`&` 拼接、内嵌 `EVAL`），静态移植到 Python 需自行实现语义；而"替换 sink"仍由 VBS 引擎求值，天然兼容，这正是动态法相对静态展开的优势。若样本用 COM 对象间接执行（如 `WScript.Shell.Run` 传入解码结果），思路相同但替换点变为对应 sink。

## 检测与防御

- 检测：脚本中出现超长 `Chr(<数字加减乘除表达式>)&Chr(...)` 串且与 `Execute` 相邻；`cscript/wscript` 从临时目录或压缩包解出路径运行 `.vbs/.vbe`；运行后同目录出现 `decode*.txt`；邮件/压缩包携带双扩展名脚本文件。
- 防御：组策略/注册表禁用 Windows Script Host（`WScript.Shell` 与 `WSH` 相关键）；启用 AMSI 与脚本块日志（VBScript 走 AMSI）；应用 ASR 规则拦截脚本类执行；允许 `.vbs` 默认用记事本打开；禁用 `wscript.exe`/`cscript.exe` 的非管理员调用并监控其子进程落地文件。
