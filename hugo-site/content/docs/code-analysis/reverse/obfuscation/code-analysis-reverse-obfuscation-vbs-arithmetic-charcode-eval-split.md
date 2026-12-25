---
id: code-analysis-reverse-obfuscation-vbs-arithmetic-charcode-eval-split
title: wmiexec-Pro 生成的 VBS 混淆还原：算术表达式逐字符编码 + chr(EVAL(除法表达式)) 现算分隔符，Split 后逐段 eval 转 ASCII 拼回原文
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: vbs-arithmetic-expression-charcode-eval-split-deobfuscation
tags:
- obfuscation
- deobfuscation
- vbs
- wmi
- wmiexec
- windows
- analysis
- eval
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1083
  verified_at: '2026-12-12T17:52:53+08:00'
  notes: 已对照原文及全部20张图核对：VBSObfuscator 生成的算术表达式长串、chr(EVAL(412650/9825)) 现算分隔符、Split 后 EVAL/Chr 拼接、随机大小写、Base64StringDecode 与 7z 解压命令行均一致；修正还原后 VBS 中 WMI 类名为 Win32_0SRecoveryConfigurationDataBackup（原写0x，依据payload.py截图放大核对）；无版本/CVE；卡内无赛事名与flag串
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-vbs-arithmetic-charcode-eval-split/
draft: false
kb_aliases:
- VBSObfuscator 还原
- 算术表达式 charcode 混淆
- VBS Split EVAL chr 还原
- wmiexec-pro VBS 混淆
- 随机大小写 VBS 混淆
- Chr(EVAL()) 分隔符
---

## 一句话结论

wmiexec-Pro 用内置 VBSObfuscator 生成的 VBS 会把原文（下一阶段 VBS）逐字符转成 ASCII 码，再把每个字符码写成随机加减乘除算术表达式，用同一分隔符拼成一整条长字符串；分隔符本身也被混淆——运行时由 `chr(EVAL("<除法表达式>"))` 现算。静态还原只需三步：先求分隔符表达式的值（如 `412650/9825 = 42 → '*'`），再按该分隔符 Split 长串，最后对每段 `eval` 得整数并 `chr` 拼接，即可拿回原文；随机变量名与随机大小写对还原无影响（VBS 大小写不敏感，变量一次赋值全局一致）。

## 原理

- **生成端（wmiexec-Pro Obfuscator.py 的 generator）**：随机生成 `subOne/subTwo` 变量名；把原始 VBS 每个字符 `c` 编码成随机算术表达式（结果等于 `ord(c)`，如 `1322-1254`、`2944*5205-5096`），以随机分隔符连接为一个长字符串；VBS 骨架大致为：
  ```vbscript
  Dim <sub1>, <sub2>, <out>
  <sub1> = "1322-1254*-2839+2944*5205-5096*-5071+..."   ' 每段是一个等于字符码的算术表达式
  <sub2> = Split(<sub1>, Chr(EVAL("<412650/9825>")))    ' 分隔符本身现算（此处得 '*'）
  For Each x In <sub2> : out = out & Chr(EVAL(x)) : Next
  EVAL(EXECUTE(out))
  End Sub
  ```
  所有关键字/变量名还被 `randCapitalization` 随机大小写混排（`Dim`→`dIm`、`Split`→`sPlit` 等），用于干扰关键字匹配类检测。
- **为什么混淆成立**：整个长串在静态表面上只是数字与运算符，不含任何可读字符串；但 VBS 的 `EVAL` 对表达式求值、`Chr` 转字符、`Split` 按动态分隔符切分，运行时按顺序执行一次即还原为原文并 `Execute`。分隔符同样用 `EVAL` 现算，避免了"分隔符为字面量"这一可被静态提取的锚点。
- **识别特征**：一条超长的 `数字+运算符` 表达式串赋值；紧随 `Split(<var>, chr(EVAL(...)))`；循环内 `Chr(EVAL(<段>))` 拼接；最后 `EVAL(EXECUTE(...))`；`Dim` 语句含多个随机大小写的长变量名。
- **还原后内容**：得到 wmiexec-Pro 的原始客户端 VBS（Exec-Command-Client 模板）——其内部用 `Base64StringDecode("<base64>")` 携带实际命令行（原文为 `7z.exe -p<口令> ... Flag.zip`），并通过 WMI 自定义类 `Win32_0SRecoveryConfigurationDataBackup` 的 `SpawnInstance_` 写 `DebugOptions`、配合 `Schedule.Service` 触发执行；Base64 段用普通 Base64 解码即得命令行（CyberChef/命令行均可）。

## 触发条件

- 获得由 wmiexec-Pro（或沿用同一 VBSObfuscator 思路）生成的混淆 VBS：可能来自 WMI 事件消费者脚本、目标磁盘、或解密后的 WMI/DCE-RPC 流量载荷（后者需先做流量解密）。
- 表达式只使用四则运算与数字（`+ - * /`），可用任意支持 `eval` 的语言模拟求值；若混入 VBS 特有函数/运算符需按 VBS 语义调整。
- 长串与分隔符表达式完整（被截断/分段传输时需先拼接）。

## 利用步骤

1. 从流量解密载荷或磁盘文件中取出完整混淆 VBS。
2. 定位 `Split` 调用的分隔符表达式：搜索 `chr(EVAL("..."))`，用 Python `eval` 计算并 `chr()` 得到分隔符（原文 `412650/9825 → 42.0 → int → 42 → '*'`）。
3. 找到被 Split 的算术长串（`Dim` 后首个长表达式赋值）。
4. `blob.split(delim)` 后逐段 `int(eval(seg))` 再 `chr()` 拼接，输出即原始 VBS 文本。
5. 对还原结果中的 `Base64StringDecode("<base64>")` 再做一次 Base64 解码，得到实际执行的命令行；结合 WMI 自定义类 + `Schedule.Service` 结构理解其执行方式（见关联卡）。

## PoC

```python
import re

vbs = open("Exec-Command-Client.vbs", encoding="utf-8", errors="ignore").read()

# 1) 分隔符表达式：Split(<var>, chr(EVAL("<expr>")))
expr = re.search(r'Split\s*\(\s*\w+\s*,\s*chr\s*\(\s*EVAL\s*\(\s*"([\d\s\.\+\-\*/]+)"\s*\)\s*\)\s*\)', vbs, re.I).group(1)
delim = chr(int(eval(expr)))          # 例: 412650/9825 -> 42 -> '*'

# 2) 被分割的算术长串
blob = re.search(r'=\s*"([\d\s\+\-\*/]+)"', vbs).group(1)

# 3) 逐段求值拼回原文
out = "".join(chr(int(eval(seg))) for seg in blob.split(delim))
print(out)   # 还原出的原始 VBS
# 其中 Base64StringDecode("<b64>") 的字符串再 base64 解码即实际命令行
```

原文实测还原出的命令行（Base64 解码后，节选结构）：`C:\Windows\7z.exe -p<password> C:\Windows\Flag.zip`——即通过 WMI 下发一条带解压口令的 7z 命令。

## 变体与关联

- 生成/执行侧：wmiexec-Pro 的 WMI 自定义类事件订阅执行模型见 [[pentest-lateral-movement-wmi-135-only-registry-output-custom-class]]（`Win32_OSRecoveryConfigurationDataBackup` + ActiveScriptEventConsumer/IntervalTimerInstruction/EventFilter/Binding）。
- 同类 VBS 混淆对照：[[code-analysis-reverse-obfuscation-hta-vbscript-hyphen-fill-string]]（连字符填充还原）、HTA 多层 unescape 卡（[[ctf-forensics-hta-layered-unescape-to-vbs-charshift-defiller]]）——混淆载体不同（填充字符 / unescape / 算术表达式），还原都是"先找还原函数、再按其求值顺序模拟"。
- 流量入口：混淆 VBS 常在 WMI/DCE-RPC 加密流量中下发，解密步骤见 [[defense-forensics-kerberos-smb2-session-key-tgsrep-wireshark-decrypt]] 与 [[ctf-forensics-kerberos-dcerpc-packet-privacy-subkey-decrypt]]。
- 边界：表达式含 VBS 特有语法（如 `&` 拼接、`\` 整除）时需改用 VBS 引擎求值；长串被拆分/换行或多层嵌套时需先归并；随机大小写不影响求值，但按关键字正则定位时要加 `re.I`。

## 检测与防御

- 检测：VBS/脚本内容中出现超长四则运算表达式串、`chr(EVAL(`、`Split(... chr(EVAL(...)))`、`Chr(EVAL(` 循环拼接、随机大小写关键字；WmiPrvSE 派生 `cscript.exe`/`wscript.exe` 且参数指向临时脚本；WMI 事件消费者（ActiveScriptEventConsumer）脚本属性包含同类结构。
- 防御：限制 WMI 远程创建类/事件订阅与 135/RPC 横向面；启用脚本块日志与 AMSI（VBScript 亦走 AMSI）；监控 WmiPrvSE 子进程与临时目录脚本落地；审计 `Schedule.Service` 任务创建。
