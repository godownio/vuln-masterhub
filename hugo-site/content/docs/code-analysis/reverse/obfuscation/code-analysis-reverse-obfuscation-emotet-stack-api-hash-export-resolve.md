---
id: code-analysis-reverse-obfuscation-emotet-stack-api-hash-export-resolve
title: Emotet API 哈希解析：栈上哈希数组 + DLL 导出表遍历哈希比对（xorword）+ 诱饵哈希，Ghidra ShowCCallScripts 取调用参数并用导出名列表反查标注 API 名
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: emotet-stack-api-hash-array-export-table-resolve
tags:
- windows
- malware-analysis
- api-hashing
- export-table
- peb
- ghidra
- obfuscation
- reverse
- script
- emotet
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1330
  verified_at: '2026-12-16T19:27:45+08:00'
  notes: 已对照原文全文与截图逐项核对：decodeAPINames(0x401230)签名(buffer/pHashArray/szHashArray/xorword/pOffsets)、栈上哈希数组常量(0x5b3088bb等)、PEB枚举kernel32/ntdll+LoadLibraryW、ShowCCallScripts输出各调用点实参、crypt32 0x410468 CryptDecodeObjectEx(0x27)、kernel32 22项命中列表(0x4104d0-0x410654)均一致；无sources/source_url字段，domain与path首段一致，未含赛事名。哈希算法原文未给出，卡片已在边界中注明；无受影响版本声明。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-emotet-stack-api-hash-export-resolve/
draft: false
kb_aliases:
- Emotet API 哈希
- decodeAPINames
- API 哈希数组解析
- 栈上哈希数组解析 API
- 导出表遍历哈希比对
- xorword 哈希异或
- 诱饵哈希
- ShowCCallScripts 定位调用
- 导出函数名列表反查哈希
---

## 一句话结论

Emotet 不保存 API 名字符串，而是把 API 名哈希成 DWORD 数组压栈，由 `decodeAPINames(buffer, pHashArray, szHashArray, xorword, pOffsets)` 用传入的 DLL 句柄遍历导出地址表，对每个导出名计算哈希并与栈上哈希比对（比较前用 xorword 对哈希做异或），命中即把 API 地址写入 pOffsets 指向的文件内偏移数组；栈上很多哈希是诱饵。分析时用 Ghidra 自带 ShowCCallScripts.java 打印每个调用点的实参（哈希数组、数量、xorword、保存偏移），再用目标 DLL 的导出函数名列表脚本反查哈希→API 名，并在对应偏移打标签。

## 原理

- **为什么用哈希**：不存 API 名称字符串，静态看不到字符串线索，提高人工分析成本。
- **函数签名与参数含义**（原文）：

```c
int decodeAPINames(
  int   buffer,       // DLL 句柄
  int  *pHashArray,   // 栈上的哈希数组指针
  uint  szHashArray,  // 哈希数组元素个数
  uint  xorword,      // 与哈希异或的 DWORD
  int  *pOffsets      // 保存 API 地址的文件内偏移数组
);
```

- **DLL 句柄来源**：调用 decodeAPINames 前先取得 DLL 句柄——通过 PEB 枚举拿 kernel32.dll 与 ntdll.dll 的句柄，其余 DLL 用 LoadLibraryW 加载（DLL 名由 XOR 例程加密保存）。
- **解析流程**：函数用句柄读取 DLL 的导出地址表（EAT），对表中每个导出名计算哈希，与压入栈的哈希数组比较（xorword 参与哈希/比较的异或，按原文注释 `DWORD xor'ed with hash`）；匹配就把对应 API 地址保存为文件内部偏移（pOffsets）。
- **诱饵哈希**：栈上并非所有哈希都有用，许多是滥竽充数、迷惑分析者的。例如一次调用压入 0x150、0x160、0x182、0x1be 个哈希，实际命中的 API 远少于该数量（crypt32.dll 的调用压了 0x27 个哈希，只解析出 1 个 API：CryptDecodeObjectEx）。
- **调用点参数形态**：ShowCCallScripts.java 输出形如 `decodeAPINames(DAT_0041247c, &local_a0, 0x27, 0x695a091, &DAT_00410410)`——句柄来自全局区、哈希数组在本地栈区、数量与 xorword 是立即数、pOffsets 指向文件内偏移数组。
- **反查思路**：拿到目标 DLL 的导出函数名列表后，对每个导出名求哈希（xorword 参与）与调用点的哈希数组比对，命中即为该哈希对应的 API 名；然后将名字标注到 pOffsets 指向的偏移处。调用点对应哪个 DLL 可由前置 decode_strings 解出的 DLL 名（LoadLibraryW 实参）或 PEB 枚举结果确定。
- **边界**：原文未给出哈希算法本身（脚本在作者仓库），也没有给出完整脚本源码；看雪/分析者需要从样本的哈希函数或对应脚本获取算法。诱饵哈希使“哈希数量=解析 API 数”的假设不成立。

## 触发条件

- 样本使用“API 名哈希数组”方式动态解析 API：PEB 枚举 / LoadLibraryW 取 DLL 句柄，再遍历导出表做哈希比对。
- 调用点参数（哈希数组位置、数量、xorword、保存偏移 pOffsets）可被识别或由脚本打印出来。
- 能准备目标 DLL 的导出函数名列表（由导出表生成，用目标系统对应版本的 DLL 或导出表脚本）。
- 分析工具：Ghidra（自带 ShowCCallScripts.java 等）；哈希算法来自样本或参考脚本。

## 利用步骤

1. 在 Ghidra 中定位解析函数（原文重命名为 `decodeAPINames`，地址 0x401230）；观察函数体开头把哈希常量写入栈上局部区：如 `MOV dword ptr [EBP-0x2d4], 0x5b3088bb`、`[EBP-0x2d0], 0xcc993a18`、`[EBP-0x2cc], 0x76d72e8d`、`[EBP-0x2c8], 0xed139539` 等。
2. 将光标放在 decodeAPINames 函数内，运行 Ghidra 自带的 Java 脚本 ShowCCallScripts.java，得到全部调用点的实参列表（调用偏移、哈希数组、数量、xorword、pOffsets）。
3. 逐个调用点确认目标 DLL：结合 decode_strings 解出的 DLL 字符串（LoadLibraryW 的实参；例如 0x4079c0 处函数解析 crypt32.dll，0x407afa 调 decode_strings 解密 DLL 名，0x407b3a 调 decodeAPINames），或 PEB 枚举得到的 kernel32/ntdll。
4. 用导出函数名单脚本为目标 DLL 生成列表文件（如 crypt32.list；原文对 ntdll.dll、kernel32.dll、advapi32.dll、shell32.dll、crypt32.dll、urlmon.dll、userenv.dll、wininet.dll、wtsapi.dll 逐个生成）。
5. 运行哈希反查脚本：输入调用点偏移（原文示例 00407b3a）与列表文件名；脚本从调用点读取压栈参数（`PUSH 0x27` / `PUSH 0x695a091` / `PUSH 0x410410`，哈希数组从 004079c0 读），对列表中每个导出名算哈希并与哈希数组比对。
6. 脚本输出 `0x410468 : CryptDecodeObjectEx`，并在 pOffsets 指向的 0x410468 处创建标签（XREF 指向 FUN_00401f10:00401f4d）。
7. 对 kernel32 调用点（数量 0x150、xorword 0x2068f5eb、pOffsets 0x4104b0、哈希数组从 0x40bca0 读）重复，得到 0x4104d0 CreateFileMappingW、0x4104d8 DeleteFileW、0x410520 VirtualProtectEx、0x410530 CreateToolhelp32Snapshot、0x4105a0 GetProcAddress、0x410654 GetFileAttributesW 等命中项。

## PoC

原文未给出哈希算法与脚本源码，以下为原文化参数与反查输出（节选）：

```text
# ShowCCallScripts.java 输出（调用点 : decodeAPINames(handle, pHashArray, sz, xorword, pOffsets)）
0040bc86 : decodeAPINames(iVar1,          &local_2d4, 0xb4,  0x571bddc1, &DAT_004109f0)
0040c98e : decodeAPINames(iVar1,          &local_544, 0x150, 0x2068f5eb, &DAT_004104b0)
004079ab : decodeAPINames(DAT_00412478,   &local_36c, 0xda,  0x176021c6, &DAT_00410cc0)
00407b3a : decodeAPINames(DAT_0041247c,   &local_a0,  0x27,  0x695a091,  &DAT_00410410)
00409827 : decodeAPINames(DAT_00412484,   &local_584, 0x160, 0x1606720e, &DAT_00411640)
0040add3 : decodeAPINames(DAT_0041248c,   &local_6fc, 0x1be, 0x3bfbfc4,  &DAT_00411d70)

# 00407b3a -> crypt32.dll（输入偏移 00407b3a，文件名 crypt32.list）
PUSH 0x27
PUSH 0x695a091
PUSH 0x410410
Getting hashes from 004079c0
0x410468 : CryptDecodeObjectEx

# 0040c98e -> kernel32.dll（输入偏移 0040c98e，文件名 kernel32.list）
PUSH 0x150
PUSH 0x2068f5eb
PUSH 0x4104b0
Getting hashes from 0040bca0
0x4104d0 : CreateFileMappingW
0x4104d8 : DeleteFileW
0x410520 : VirtualProtectEx
0x410524 : GetProcessHeap
0x410530 : CreateToolhelp32Snapshot
0x410550 : MultiByteToWideChar
0x410594 : WriteFile
0x4105a0 : GetProcAddress
0x410604 : CreateMutexW
0x410610 : UnmapViewOfFile
0x410654 : GetFileAttributesW
```

反查逻辑示意（哈希算法与取参细节需按样本/作者脚本补齐）：

```python
# 对单个调用点：hash_array 为栈上哈希数组地址，sz 为元素数，xorword 为异或字
for i in range(sz):
    target = getInt(hash_array.add(4 * i))          # 压栈的哈希项
    for name in export_names:                       # 来自 crypt32.list / kernel32.list
        if (hash_api_name(name) ^ xorword) == target:   # 比较前与 xorword 异或（按原文注释）
            print(f"{offsets[i]:#x} : {name}")      # pOffsets[i] 即保存 API 地址的偏移
            break
# 未命中的哈希项即诱饵，属正常现象
```

## 变体与关联

- 关联：[[code-analysis-reverse-obfuscation-dridex-api-hash-crc32-xor-key]]（Dridex 用 crc32(name) ^ 0x7AF3DA47 与 HashDB 反查）。
- 关联：[[code-analysis-reverse-obfuscation-salted-fnv1a-api-hash-resolve]]（加盐 FNV-1a，哈希后与 4 字节盐再哈希）。
- 关联：[[code-analysis-reverse-obfuscation-shellcode-api-hash-ror13-blobrunner]]（ROR13 类哈希，Ghidra 定位 PUSH hash + CALL reg）。
- 关联：[[code-analysis-reverse-windows-amadey-api-hash-loader-c2-config]]（PEB 遍历 + 自定义 hash + 动态断点确认常量）。
- 关联：[[code-analysis-reverse-windows-driver-cdata-xor-api-resolution]]、[[code-analysis-reverse-windows-selfdecoding-shellcode-entry-jmp-peb-hash-c2-analysis]]（PEB 取 kernel32 + 导出名哈希匹配）。
- 变体（算法不同）：哈希换成 CRC32/FNV/ROR13/自定义算法时只替换 hash_api_name；xorword 存在与否及异或位置按函数体调整。
- 变体（哈希数组位置不同）：可位于栈、.data 或堆；此时 pHashArray 不是栈局部区，显示在调用实参为指针常量。
- 变体（诱饵）：数量很多时优先比较命中项；不要以哈希数组长度推断 API 数量。

## 检测与防御

- 检测（分析侧）：函数体内出现“PEB 遍历 / LoadLibraryW 加载 DLL → 读导出表 → 对导出名做哈希循环 → 与数组逐项比较”的形态；调用点前有连续 `MOV dword ptr [EBP-xx], imm32` 形式的哈希数组初始化。
- 检测（防守侧）：EDR 监控对 PEB 的读取（fs:[0x30]）、LoadLibraryW 之后立即遍历导出表的行为，以及解析后调用到的敏感 API 序列（VirtualProtectEx、CreateToolhelp32Snapshot、GetThreadContext、WriteFile 等）。
- 防御：API 名哈希只是混淆；对解析后的 API 调用做用户态钩子/ETW 监控仍能观察到最终行为；字符串/哈希混淆不能替代代码签名与最小权限等真实边界。
- 边界：哈希算法未在原文给出，需从样本函数或对应脚本取得；诱饵哈希会让按数量预测 API 数量失效，需逐项核对命中。
