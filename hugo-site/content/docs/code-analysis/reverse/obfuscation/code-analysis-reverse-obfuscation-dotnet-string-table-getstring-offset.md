---
id: code-analysis-reverse-obfuscation-dotnet-string-table-getstring-offset
title: .NET 混淆字符串表按偏移取串：查表函数 iAGT7PZUW(offset) 经包装方法调 GetString(bytes, index, count)，表内偏移处先有 4 字节长度 DWORD 再跟字符串，dump 内存表即可解出硬编码口令/常量
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: dotnet-embedded-string-table-getstring-offset-decode
tags:
- dotnet
- obfuscation
- string-table
- getstring
- offset
- hardcoded
- static-analysis
- csharp
- malware-analysis
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1517
  verified_at: '2026-12-22T08:37:39+08:00'
  notes: 已对照原文与本地图 17-19 核对：iAGT7PZUW(int)→aMDjge9fDvHIartRnZ→obj.GetString(bytes,index,count)、0x20+4 偏移与 num19 参数、表内 0x464 处 2C 00 00 00 长度前缀 + UTF-16LE 串（maaf saya lupa passnya）均与原文一致；未设 affected_versions；未实机复现。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-dotnet-string-table-getstring-offset/
draft: false
kb_aliases:
- .NET 字符串表 偏移 取串
- GetString bytes index count
- iAGT7PZUW
- 自定义字符串表 dump
- .NET 混淆 硬编码密码 提取
- 字符串表 首 DWORD 长度
- dotnet string table offset decode
- 表内偏移 取明文
---

## 一句话结论

遇到 .NET 混淆样本把字符串集中进一张字节表、代码里只剩 `X.iAGT7PZUW(offset)` 这类查表调用时：跟到它的实现——`iAGT7PZUW(int)` 的 IL 调 `m4bpguG5abU260W8Ln.aMDjge9fDvHIartRnZ(obj, bytes, index, count)`，后者只有一句 `return obj.GetString(bytes, index, count);`——在调试器里把这张表 dump 出来，按"表内偏移处先 4 字节长度 DWORD、后跟该长度的字符串"的布局解码，就能静态读出硬编码口令/后缀/常量（本例偏移 1124/0x464 处：`2C 00 00 00` + 0x2c 字节 → `maaf saya lupa passnya`）。

## 原理

- **混淆把字面量搬进表**：这类 .NET 混淆器把代码里所有字符串常量放进一张字节表（托管资源的 byte[]/静态字段），把原使用点改成"按偏移查表"的辅助函数（本例类名 `m4bpguG5abU260W8Ln` 的 `iAGT7PZUW(int)`），反编译后看不到明文字符串，`strings` 扫描也拿不到，得先搞清表的布局才能读。
- **调用链（原文截图）**：
  - `iAGT7PZUW(int num)` 的 IL（IL_3662 处）：`return m4bpguG5abU260W8Ln.aMDjge9fDvHIartRnZ(m4bpguG5abU260W8Ln.16FiCNjTaF85chFg1N(), m4bpguG5abU260W8Ln.kcG8QkhrG,   + 4, num19);`——取了一个对象（`16FiCNjTaF85chFg1N()`，通常是 Encoding 或类似工厂）、表 `kcG8QkhrG`、索引（`0x20 + 4`）和参数 length 相关量（`num19`）。
  - `internal static object aMDjge9fDvHIartRnZ(object obj, object bytes, int index, int count)` 的实现：`while (false) { object arg_0A_0 = null[0]; } return obj.GetString(bytes, index, count);`——本体就是 `obj.GetString(bytes, index, count)`（对应 `Encoding.GetString(byte[], index, count)` 的那类方法），即"从字节表按 index/count 解字符串"。
  - 于是 `iAGT7PZUW(offset)` 语义 = 从字符串表按偏移取一个字符串。
- **表内布局**：原文在调试器 dump 字符串表后指出"第一个 DWORD 为字符大小"——示例 `2C 00 00 00`（小端 0x2c = 44 字节 = 22 个 UTF-16 字符），紧随其后是字符串本体（UTF-16LE）。截图 06 的十六进制（0460h 行附近）也印证偏移 1124（0x464）后跟 `2C 00 00 00` 再后面是 `6D 61 61 66 2E 20 73 61 79 …` 对应 "maaf saya lupa passnya" 的 UTF-16 字节。
- **调用点直接给 offset**：反编译代码里可直接看到 `iAGT7PZUW(1124)`（Form2 与 TextBox1 比较）、`iAGT7PZUW(322)`（`.fucking` 后缀，`EndsWith(...)`）、`iAGT7PZUW(804)`（SHA512 派生口令）等；所以把所有 offset 收集起来就能逐个还原常量。
- **为什么能静态取**：表随样本在内存/资源中，运行到 `iAGT7PZUW` 时把表 dump 到本地（原文："在此时，也可以将字符表dump出来，保存到本地进行查看"）即可；不必为每个调用点都运行一次。

## 触发条件

- 已反编译 .NET 样本（dnSpy/ILSpy 等），能定位字符串查表函数及其实现；
- 表可拿到：托管字段/静态构造/reource 中的 byte[]，或在调试器里停下来 dump 内存；
- 表布局符合"偏移指向 length-prefixed 字符串"（原文样本如此；不同混淆器格式不同，需要核对编码与端序）。

## 利用步骤

1. 在反编译结果中找"被大量调用、带小整数参数的静态方法"（如 `iAGT7PZUW(322)`、`iAGT7PZUW(804)`、`iAGT7PZUW(1124)`），它通常就是字符串查表函数。
2. 打开其 IL/实现：确认最终落到 `GetString(bytes, index, count)` 一类的取值原语，并找出表的来源（字段 `kcG8QkhrG` 等）与索引方式。
3. 在调试器运行到该函数（或表初始化后）dump 整张表到本地；也可直接从资源中抽字节。
4. 按偏移解码：offset 处读 4 字节小端 DWORD 作长度 L，再取 L 字节按 UTF-16LE 解码。
5. 例：offset 1124（0x464）→ `2C 00 00 00` → L=0x2c → "maaf saya lupa passnya"；再解 322 → `.fucking`、804 → 密钥派生用的口令。
6. 若发现表被加密/压缩（本样本没有），按 `iAGT7PZUW` 内层逻辑先还原字节表再套上述布局。

## PoC

```python
# 调试器里 dump 出字符串表 → 按偏移取串（本例布局：DWORD 小端长度 + UTF-16LE）
data = open("strtable.bin", "rb").read()

def get_str(off: int) -> str:
    n = int.from_bytes(data[off:off+4], "little")
    return data[off+4:off+4+n].decode("utf-16-le")

print(get_str(1124))   # -> maaf saya lupa passnya
print(get_str(322))    # -> .fucking
```

```text
# dnSpy 操作要点（原文）
1) 找到 iAGT7PZUW(int) 并在其内断下 / 执行到表已初始化
2) 把 kcG8QkhrG（byte[] 字符串表）的内容 dump 到本地文件
3) 按 offset 读 DWORD 长度 + 内容
```

## 变体与关联

- 关联（自动化 .NET 字符串解密）：[[code-analysis-reverse-obfuscation-obfuscar-dnlib-string-auto-decrypt]]、[[code-analysis-reverse-obfuscation-agilenet-megadumper-de4dot-method-token-string-decrypt]]、[[code-analysis-reverse-obfuscation-xorstringsnet-automated-decrypt]]（同类思路：定位解密函数/表格式后批量还原）。
- 落到具体样本：[[code-analysis-reverse-windows-dotnet-fixed-key-sha512-aes-iv-ransomware-decrypt]]（用本方法取到 `.fucking` 后缀、SHA512 派生串与 Form2 固定密码）。
- 变体：GetString 也可能指向 `Encoding.UTF8.GetString(bytes,index,count)`（表为 UTF-8）；长度前缀可能不是 DWORD 或不在偏移处（要看包装函数）；一些混淆器还会为每串加密或压缩，需先解密再按同布局取。
- 边界：表在内存动态生成/解密且一次性销毁、或索引被文号表(caller id)间接映射时，按偏移直接扫不一定命中；应跟随查表函数逻辑而非假设布局。

## 检测与防御

- 用途：逆向/取证分析技法（提取样本硬编码口令、后缀、派生种子）。
- 视角：字符串表混淆只是提高静态分析成本，不是保护——查表函数与表都在样本内，dump 即可读；对抗者若进一步加密表，需要为解密逻辑付出更多分析。
- 检测：.NET 样本反编译出现"大量 int 参数的静态查表函数 + 长度前缀字符串表"可作为混淆特征（可做 YARA/静态规则）；IR 人员可据此快速取密码恢复文件。
