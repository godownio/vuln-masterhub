---
id: code-analysis-reverse-windows-append-garbage-delete-file-antiforensics
title: 命令文件反取证：删除前写入随机长度无用数据（AppendGarbageAndDelete），实现 bug 在文件尾残留无意义内容
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: append-garbage-delete-command-file-antiforensics
tags:
- anti-forensics
- file-deletion
- overwrite
- windows
- malware-analysis
- atm-malware
- command-file
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1433
  verified_at: '2026-12-20T17:08:59+08:00'
  notes: 已对照原文与图13核对：AppendGarbageAndDelete 的 FileSize+GenerateRandomValue(10,1024) 垃圾量、CreateFileA/SetFilePointer(FILE_END)/WriteFile/DeleteFile 流程与伪代码一致；原文未解释 bug 具体成因
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-append-garbage-delete-file-antiforensics/
draft: false
kb_aliases:
- AppendGarbageAndDelete
- 覆写后删除命令文件
- 随机垃圾覆写删除
- 反取证覆写删除
- Atmosphere 命令文件清理
- GenerateGarbage
---

## 一句话结论

恶意软件（原文为 ATM 恶意软件 Atmosphere）在用特定扩展名的命令文件接收并执行命令后，会调用类似 `AppendGarbageAndDelete` 的例程：生成“原文件大小 + 随机 10~1024 字节”的无用（垃圾）数据写入文件，再删除该文件，以阻碍对命令内容的取证；但作者实现有逻辑错误，会在文件结尾处留下一些无意义内容，反而可能成为取证或同源性判断的线索。

## 原理

- **反取证动机**：直接删除文件后，其内容可能仍残留于磁盘未分配区域或相关记录中；删除前先向文件写入无用数据，可破坏文件内容，增加取证恢复难度。
- **原文描述**：“程序会通过特定扩展名的文件来接收命令，然后读取命令并执行；恶意软件作者还会用一些无用的话覆写这些文件，然后删除这些文件来阻碍研究人员的取证工作。但软件逻辑中存在错误，错误会导致在文件结尾处写入一些无意义的内容。”
- **图 13 反编译函数 `AppendGarbageAndDelete(LPCSTR lpFileName)` 的逻辑**：
  - `IsFileExists(lpFileName)` 为真时：`FileSize(file)` 取原大小 → `GenerateRandomValue(10, 1024)` 取随机值 → `GenerateGarbage(&garbageBuffer, fileSize + randomVal)` 生成“原大小 + 10~1024 字节”的垃圾数据 → `CreateFileA(file, 0x40000000, 5, 0, 4, 0x82, 0)` 打开文件；
  - `SetFilePointer(handle, 0, &off, 2)`（第 4 参数 2 = FILE_END，定位到文件尾）→ `WriteFile(handle, lpBuffer, nNumberOfBytesToWrite, ...)` 写入垃圾 → `CloseHandle` → `DeleteFile(file)`；
  - 即“写入垃圾 → 删除”，且写入量比原文件多 10~1024 字节的随机增量。
- **同源线索**：原文称 Silence 使用的软件中也存在该错误，据此推测两款恶意软件出自同一作者；取证时残留的“无意义内容”与函数行为可作同源判断依据。
- **边界**：图 13 为反编译伪代码（变量名由反编译器生成），原文未解释 bug 的具体成因；本卡只按原文与截图描述，不对 bug 机制做超出原文的推断。

## 触发条件

- 恶意软件经文件（命令文件/临时文件）下发指令并执行完毕，需要在删除前清理内容。
- Windows 环境，目标文件存在（`IsFileExists` 为真）。

## 利用步骤

1. 准备要清理的文件路径（如命令文件）。
2. 文件存在时取文件大小，与 `GenerateRandomValue(10, 1024)` 的随机值相加。
3. 生成该大小的垃圾数据并写入文件（原文称“覆写”，反编译代码显示以 FILE_END 为基准写入），关闭句柄。
4. `DeleteFile` 删除文件。
5. 取证视角：即使文件被删除，也应关注文件尾残留的无意义内容与实现漏洞。

## PoC

无 PoC（原文仅给出反编译截图，未提供可运行代码）。按图 13 整理的伪代码：

```c
char AppendGarbageAndDelete(LPCSTR lpFileName) {
    if (!IsFileExists(lpFileName)) return 0;
    fileSize = FileSize(file);
    randomVal = GenerateRandomValue(10, 1024);
    GenerateGarbage(&garbageBuffer, fileSize + randomVal);
    h = CreateFileA(file, 0x40000000, 5, 0, 4, 0x82, 0);
    if (h != (HANDLE)-1) {
        SetFilePointer(h, 0, &off, 2);   /* 2 = FILE_END */
        WriteFile(h, lpBuffer, nNumberOfBytesToWrite, &written, 0);
        CloseHandle(h);
    }
    return DeleteFile(file);
}
```

## 变体与关联

- [[pentest-c2-atmosphere-atm-fwmain32-injection-command-file]]（该函数所属的 Atmosphere ATM 恶意软件与命令文件机制）。
- [[pentest-c2-silence-kikothac-command-protocol-hash-prefix-cmd-passthrough]]（同组织 Silence 的 C2 命令协议）。
- 同类反取证卡：[[code-analysis-reverse-windows-self-delete-ads-wtfbbq]]（运行中可执行文件自删除）、[[code-analysis-reverse-windows-snake4444-ransomware-string-decrypt-bat-antiforensics]]（勒索 BAT 清日志/自删）。
- 变体：写入量 = 原大小 + 10~1024 随机字节；原文称亦可据同一 bug 在 Silence 软件中的存在判断同作者。

## 检测与防御

- 检测/取证：文件被随机大小垃圾内容写入后立即删除（文件系统审计/EDR 文件事件）；对删除文件做残留检查时关注文件尾的无意义内容；样本中检索 `AppendGarbageAndDelete`、`GenerateGarbage` 等字符串；关注 `C:\intel\` 类输出目录。
- 防御：命令/日志文件使用独占打开或只读权限、避免落地到可被恶意软件改写的目录；关键日志异地实时留存；终端监控异常文件写入与删除行为。
