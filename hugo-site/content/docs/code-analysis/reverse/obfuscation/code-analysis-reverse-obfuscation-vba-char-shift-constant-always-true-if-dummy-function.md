---
id: code-analysis-reverse-obfuscation-vba-char-shift-constant-always-true-if-dummy-function
title: VBA 宏混淆组合：字符串逐字符 ASCII 减固定常数解码（每样本常数不同，如 5）、恒真 If（1 < 9）包住解码循环当死代码、返回 0 的诱饵函数与假字符串常量
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: vba-char-shift-decode-always-true-if-dummy-function
tags:
- code-analysis
- obfuscation
- vba
- macro
- string-encoding
- char-shift
- dead-code
- dummy-function
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1398
  verified_at: '2026-12-19T22:59:19+08:00'
  notes: 已对照原文及 img/09-12 源码截图核对：MSART8/modemcsa 的 Chr(Asc(Mid(...))-msgfilt) 减常数解码（样本常数 5）、恒真 If wmpconfig<WMI_Tracing（1<9）包住解码循环、返回 0 的 GRAPH 诱饵函数、hex 转文本另一解码器、原文称不同样本常数不同均一致；PoC 为 Python 复写示意。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-vba-char-shift-constant-always-true-if-dummy-function/
draft: false
kb_aliases:
- VBA 字符减常数解码
- MSART8 modemcsa Chr Asc 减
- 恒真 If 死代码 混淆
- 返回 0 的诱饵函数
- VBA char shift constant decode
---

## 一句话结论

该宏把要用的字符串和下一阶段代码都编码在 VBA 里：解码器 `MSART8(src)` 遍历每个字符调用 `modemcsa`，`Chr(Asc(Mid(src, pos, 1)) - msgfilt)` 把 ASCII 值减去一个**每样本不同的常数**（样本里是 5）后拼回明文；解码循环外面套一个恒真条件 `If wmpconfig < WMI_Tracing Then`（`wmpconfig = 1; WMI_Tracing = wmpconfig * 9`）变成「假死代码」，还附带若干只做假字符串拼接、最终 `test_startfile5 - test_startfile5` 返回 0 的诱饵函数（如 `GRAPH`）与随机拼的假常量（如 `"Numqux{hRnIUqzlns"`）。另有 hex→文本 的解码器。

## 原理

- **字符减常数（移位凯撒）**：`modemcsa(mr_in, pos, k) = Chr(Asc(Mid(mr_in, pos, 1)) - k)`，`MSART8` 把结果串接起来。所以整个字符串就是原文各字符 ASCII 加同一常数 k。该方法没有密钥只有常数，但会扰乱字符串搜索（宏里存的是 `"FUUI..."` 这样字面量看不见的乱码）；原文明确说明「不同样本中的这些常数值是不同的」（如 k=5），所以分析时把 k 当未知量、枚举 1..30（或看 `Asc` 减数的立即数）即可。
- **恒真 If 作 dummy（死代码）**：`Dim wmpconfig As Integer: wmpconfig = 1: Dim WMI_Tracing As Integer: WMI_Tracing = wmpconfig * 9: If wmpconfig < WMI_Tracing Then For ... 解码循环 ... Next`。`1 < 9` 恒成立、结果与条件无关，纯为增加静态分析和阅读难度；它让解码循环看起来「受条件控制」，而实际每次都跑。另有「If 描述判断结果一般都是 true」的其它无意义判断。
- **返回 0 的诱饵函数**：`Function GRAPH(test_startfile5 As Integer, system As String)` 里拼了很多假字符串（`system = "Numqux{hRnIUqzlns"`、`If web_hightrust > webdav Then system = "nuxxwq" + system`、`test_idlehistory = test_startfile5 * 2` 等），最后 `test_idlehistory = test_startfile5 - test_startfile5: GRAPH = test_idlehistory` → 恒返回 0。这类函数调用后结果是多少并不重要，作用是把真正的重要字符串常数藏在一堆假字符串里、摊薄分析。
- **另一解码器**：文档还提到宏里另一个解码函数是把十六进制字符串转文本（`Hex`→文本），说明宏中混用多种编码（字符移位 + hex）提高去混淆成本。
- 结论：VBA 混淆没改变字符可逆变换的本质——找到解码函数 + 直接内联 call（用 Python 实现减常数循环、或 VBA 里直接跑函数）就能把一切常量还原成明文。

## 触发条件

- 拿到带 VBA 宏的 Office 文档源码（可用 olevba/olevba --vba 提取）。
- 宏字符串/命令以乱码字面量形式出现，集中经由一个「逐字符取 Asc/Chr、带加减常量」的函数处理；解码循环外有恒真条件；有可疑的「算了一堆却返回 0/常数」的函数。
- 常数 k 可枚举（1..30 可读字符就能试出）；出现 `Chr(Asc(..)-x)` 或 `Chr(Asc(..) Xor y)` 靠 Python 复写即可。

## 利用步骤

1. 用 `olevba`/`oletools` 导出所有 VBA 模块（含 UserForm、类模块），寻找遍历字符串、`Asc/Chr/Mid` 的函数（样本名 `MSART8`、`modemcsa`，每样本名字可能变）。
2. 从 `modemcsa` 读出常量 `msgfilt`（样本为 5，也可能在调用处传入）——注意它的赋值；若被变量混淆就看 `Asc(...) -` 的减数。
3. 用 Python 复写解码：`''.join(chr(ord(c)-k) for c in s)`，对所有以 `MSART8("...")` 包裹的字符串批量解码；若 k 没读出来就枚举 1..30 只要出现可读词（"Scripting.FileSystemObject"、"APPDATA" 等）即命中。
4. 忽略恒真 If 死代码和返回 0 的诱饵函数（可直接删掉这些无意义判断）；找另一个 hex→文本 解码器，对所有 hex 常量做转换。
5. 解出的字符串会露出真实的 COM ProgID、环境变量、路径、URL、PowerShell/HTA 下一阶段代码。

## PoC

```python
def decode_vba(s: str, k: int) -> str:
    # 对应 modemcsa：Chr(Asc(Mid(s, i, 1)) - k)，k 即样本里的 msgfilt 常量
    return ''.join(chr(ord(c) - k) for c in s)

# 找到 MSART8("....") 包裹的乱码串后，先读它的 k；不确定时枚举可打印结果
samples = ['...']          # 从宏里抄出的乱码字面量
for k in range(1, 31):
    out = [decode_vba(s, k) for s in samples]
    if any('Scripting.FileSystemObject' in o or 'APPDATA' in o for o in out):
        print('k =', k, out)
```

## 变体与关联

- 关联：[[code-analysis-reverse-obfuscation-vba-form-hidden-code-base64-deflatestream-decode]]、[[code-analysis-reverse-obfuscation-vbe-powershell-dotnet-layered-sample]]、[[code-analysis-reverse-obfuscation-hta-vbscript-hyphen-fill-string]]、[[code-analysis-reverse-obfuscation-vbs-arithmetic-charcode-eval-split]]、[[code-analysis-reverse-obfuscation-vbs-chr-junk-powershell-selfread-gzip-reverse-appdomain-load]]、[[ctf-reverse-docm-vba-certutil-decode-shift-xor-check]]（都是 VBA/VBS 字符级编码还原）。
- 变体：变换不一定是减法，也可能是 `+常量`、`Xor 常量`、`Chr(Asc(...))` 加位置相关的 i，base64/hex；都按「反函数」试一遍。
- 变体：恒真条件可用 `If 1 Then`、`If Not False Then`、`If Len("x")>0 Then`；诱饵函数返回值可用于别处（如伪装成检真值），需看调用点是否真影响逻辑。
- 边界：若 char 变换是多表或带前后依赖，逐字符独立法失效，需要复写整个解码器（或者直接在隔离的 VBA 环境跑解码函数）。

## 检测与防御

- 分析方：对含 `Chr(Asc(` 的函数、`Asc(..) -` 常量与 `If ... Then For` 死代码提高敏感度；写脚本把宏内所有字符串字面量批量过一遍 decode 即可。
- 检测规则：VBA 中出现「逐字符 Asc/Chr 加常数」解码函数、恒真条件包住循环、若干返回 0 的复杂函数、大量假字符串常量 —— 都是宏混淆的典型特征（可作为 YARA/启发式检测特征）。
- 防护/检测方：单纯字符移位/异或常数挡不住自动化枚举；用需密钥的加密（AES/RSA 等）+ 反调试/反沙箱才有效。
