---
id: code-analysis-reverse-obfuscation-vbs-executeglobal-replace-xmldom-binbase64-dropper
title: VBS 脚本解码 dropper：ExecuteGlobal 动态执行函数返回的解码源码，Replace 解字符混淆 + XMLDOM bin.base64 出字节 + ADODB.Stream 落盘 + WScript.Shell.Run 拉起
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: vbs-executeglobal-replace-xmldom-binbase64-dropper
tags:
- vbs
- obfuscation
- base64
- xmldom
- adodb-stream
- executeglobal
- dropper
- malware-analysis
- deobfuscation
- windows
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1349
  verified_at: '2026-12-17T07:58:51+08:00'
  notes: 已对照原文与图06/13/14/15核对：brush 的 ExecuteGlobal naira、cloth 的 m_u_t_e_x=&^ C:/Program Files/Git/ the_const=m / Replace 还原 base64、bas_6_4_2_bin 的 XMLDOM createElement(tmp) DataType=bin.base64 Text→NodeTypedValue、lizard 的 ADODB.Stream Type=1/Write/Position/Type=2/Charset us-ascii/ReadText、longText/longText1 经 decodeBase64 后 writeBytes 到 stubpath(ntfsmgr.jar)/stubpath1(sKXoevtgAv.vbs) 及 wshShell1.Run 拉起，均与原文一致；无 CVE，未设 affected_versions。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-vbs-executeglobal-replace-xmldom-binbase64-dropper/
draft: false
kb_aliases:
- VBS ExecuteGlobal 动态执行
- XMLDOM bin.base64 NodeTypedValue
- VBS Replace 解字符混淆
- ADODB.Stream writeBytes
- VBS 混淆解码 dropper
- VBScript base64 解码释放文件
---

## 一句话结论

这段 VBS dropper 把函数/变量名全部随机化，数据段是“被字符替换混淆过的 base64”：运行时 `Replace(m_a_i_n, "&^", "m")` 还原出 base64，`bas_6_4_2_bin` 用 `CreateObject("Microsoft.XMLDOM").createElement("tmp")` + `DataType="bin.base64"` + `.Text` + `.NodeTypedValue` 解成字节数组，经 `ADODB.Stream` 的 `writeBytes` 写成 `%APPDATA%\Roaming\ntfsmgr.jar` 与 `sKXoevtgAv.vbs`，最后 `WScript.Shell.Run("""" & stubpath & """")` 拉起；`ExecuteGlobal naira` 则把函数返回（传给形参 `naira`）的源码字符串动态执行。

## 原理

- **`ExecuteGlobal` 动态执行字符串**：`brush(chair, milo, sound, clef, sule, naira)` 里只有一个 `For i = 0 To 0 : ExecuteGlobal naira : Next`——`naira` 实参是上层函数解码出的源码文本，`ExecuteGlobal` 在全局作用域执行它；`For i = 0 To 0` 只是让 `ExecuteGlobal` 包在循环体里的障眼法。
- **字符替换混淆 base64**：`cloth(...)` 里 `m_u_t_e_x = "&^"`、`the_const = "m"`、`m_a_i_n = "<带替换字符的 base64>"`，再 `pau_sed = Replace(m_a_i_n, m_u_t_e_x, the_const)` 把 `&^` 换回 `m`；之后才交给解码函数 `bas_6_4_2_bin(Nothing, 1, pau_sed, 10, 87, False)`。直接 base64 解码会失败，必须先做 Replace。
- **XMLDOM 的 `bin.base64` 解码**：`Set ms_lmx_dfa = CreateObject("Microsoft.XMLDOM")` → `Set ms_pmt_dfa = ms_lmx_dfa.createElement("tmp")` → `ms_pmt_dfa.DataType = "bin.base64"` → `ms_pmt_dfa.Text = kili` → 读 `ms_pmt_dfa.NodeTypedValue` 得到字节数组（VBScript 里把 base64 转二进制的便捷手段）。
- **`ADODB.Stream` 读写二进制/文本**：全局 `Set verb = CreateObject("ADODB.Stream")`；`lizard(...)` 里 `verb.Type = 1`（二进制）、`Open`、`Write water`、`Position = 0`、`Type = 2`、`Charset = "us-ascii"`、`ReadText` 做二进制↔文本转换；另有 `writeBytes stubpath, decoded` 把 `decoded` 字节写文件。
- **落盘与拉起**：后续代码里 `longText1 = "<大段 base64>"`、`Set wshShell1 = CreateObject("WScript.Shell")`、`stubpath = appdatadir & "\ntfsmgr.jar"`、`decoded = decodeBase64(longText)`、`writeBytes stubpath, decoded`、`On Error Resume Next`；另一路 `decodeBase64(longText1)` → `writeBytes stubpath1, decoded1` → `wshShell1.Run("""" & stubpath1 & """")`（`stubpath1` 为 `%APPDATA%\Roaming\sKXoevtgAv.vbs`）。
- **为什么能混过静态查杀**：函数/变量名无意义且随机（`lizard`、`bas_6_4_2_bin`、`brush`、`cloth`、`naira`…），数据被 Replace 处理过、分散在多个函数里，真正的 payload 是 base64/二进制，最终由 WSH 自带 COM 对象完成解码、落盘、执行，全程不需要额外可执行文件。

## 触发条件

- 样本为 Windows VBScript（`wscript`/`cscript` 运行），或宿主为任意调用 WSH 的投递链（如恶意 JAR 释放 VBS）。
- 需分析/还原该 dropper：静态看得到 `ExecuteGlobal`、`Replace`、`XMLDOM` `bin.base64`、`ADODB.Stream`、`WScript.Shell.Run` 这些特征调用。
- 在隔离环境做动态验证时需 Windows Script Host 可用，且脚本不依赖网络。

## 利用步骤

1. 搜 `ExecuteGlobal`/`Execute` 调用点：找到被执行的字符串来源（原文是 `brush(..., naira)` 的实参，由解码函数返回），先停下动态执行（把 `ExecuteGlobal` 换成 `WScript.Echo` 或写文件）把该文本 dump 出来。
2. 追数据流：`Replace(obf, "&^", "m")` 恢复 base64 → `XMLDOM bin.base64` 的 `.NodeTypedValue` 得到二进制 → `ADODB.Stream` / `writeBytes` 写出。
3. 提取 `stubpath`（`appdatadir & "\ntfsmgr.jar"`）与 `stubpath1`（`%APPDATA%\Roaming\sKXoevtgAv.vbs`）及 `WScript.Shell.Run` 的拉起命令。
4. 离线解码：`base64.b64decode(raw.replace("&^", "m"))` 得到 `ntfsmgr.jar`；再按同样方法解 `longText1` 得 `sKXoevtgAv.vbs`。
5. 逐层继续：`ntfsmgr.jar` → `operational.Jrat` → `%TEMP%` 的 `.class`；`sKXoevtgAv.vbs` → Houdini VBS 蠕虫。

## PoC

无攻击 PoC；最小还原代码（离线解码，未在本机执行）：

```python
import base64

raw = "<从 cloth() 的 m_a_i_n 抄出的混淆 base64>"
data = base64.b64decode(raw.replace("&^", "m"))   # m_u_t_e_x="&^" → the_const="m"
open("stage2.bin", "wb").write(data)              # PK... 即 ntfsmgr.jar
```

原文关键 VBS 形态：

```vbscript
Private Sub brush(chair, milo, sound, clef, sule, naira)
    For i = 0 To 0
        ExecuteGlobal naira
    Next
End Sub

Private Function bas_6_4_2_bin(kintu, kinpo, kili, manj, aaro, sport)
    Set ms_lmx_dfa = CreateObject("Microsoft.XMLDOM")
    Set ms_pmt_dfa = ms_lmx_dfa.createElement("tmp")
    ms_pmt_dfa.DataType = "bin.base64"
    ms_pmt_dfa.Text = kili
    bas_6_4_2_bin = ms_pmt_dfa.NodeTypedValue
End Function
```

## 变体与关联

- 同文卡：`bymqzbfsrg.vbs`/`ntfsmgr.jar` 的完整感染链见 [[pentest-initial-access-jar-attachment-mainclass-resource-vbs-wscript-dropper]]；同文 WMI 枚举杀软见 [[code-analysis-reverse-anti-debug-vbs-wmi-securitycenter2-antivirus-enum]]。
- 同类 VBS 混淆还原卡：[[code-analysis-reverse-obfuscation-vbs-execute-chr-arith-sink-replacement-dump]]（Chr 算术拼接 + 替换执行入口 dump）、[[code-analysis-reverse-obfuscation-vbs-arithmetic-charcode-eval-split]]（逐字符算术表达式）、[[code-analysis-reverse-obfuscation-vbe-powershell-dotnet-layered-sample]]（VBE→PS→.NET 多层样本的 MSXML2/ADODB.Stream Base64 解码）。
- 变体：Replace 的“混淆字符集”与替换目标可任意（本例 `&^`→`m`）；解码可用 `MSXML2.DOMDocument`、`Microsoft.XMLDOM`、`ADODB.Stream`，或 PowerShell `[Convert]::FromBase64String`；`ExecuteGlobal` 可换 `Execute`/`Eval`。

## 检测与防御

- 检测：VBS 中出现 `XMLDOM` + `bin.base64` + `NodeTypedValue`、`ADODB.Stream` 的 `Type = 1` 二进制写、`ExecuteGlobal`、`WScript.Shell.Run` 组合；超长 base64 字符串（或经 Replace 后为 base64）的脚本；`wscript.exe` 衍生出的写 `%APPDATA%`/`%TEMP%` 脚本/可执行文件行为。
- 防御：禁用或限制 Windows Script Host；对 WSH 子进程与 COM 对象调用做 EDR 监控；脚本样本分析时按上法先停 `ExecuteGlobal` dump 文本，再离线解码各层。
