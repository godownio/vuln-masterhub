---
id: binary-pwn-stack-win32-except-handler4-scope-table-forgery-gs-cookie
title: Win32 _except_handler4 scope table 伪造：伪造 GSCookieOffset/EHCookieOffset 通过 GS 校验并劫持 FilterFunc
type: scenario
domain: binary
path: binary/pwn/stack
technique: win32-except-handler4-scope-table-forgery-filterfunc-hijack
tags:
- pwn
- stack
- windows
- seh
- gs
- canary
- exception-handling
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V970
  verified_at: '2026-11-20T15:33:23+08:00'
  notes: 已对照原文全文与 6 张图片核对：_EH3_EXCEPTION_REGISTRATION(_EH4 帧 Next/ExceptionHandler/ScopeTable/TryLevel)与 _EH4_SCOPETABLE(GSCookieOffset/GSCookieXOROffset/EHCookieOffset/EHCookieXOROffset + ScopeRecord EnclosingLevel/FilterFunc/HandlerFunc)结构、ValidateLocalCookies 两条 XOR 校验、GSCookieOffset=-2 跳过第一条、EHCookieOffset=0x0FFFFFFCC+EHCookieXOROffset=0 需放真实 __security_cookie、_except_handler4_common 以 *securityCookies ^ *(sehFrame+8) 解密 scopeTable 并按 tryLevel 索引调用 FilterFunc、EnclosingLevel=-2 跳出，均与原文一致；PoC 的 scopeTable/ScopeRecord/sehFrame 与原文 payload 相同。原文 64 位差异（rcx/rdx/r8/r9、MOVAPS 16 字节对齐）并入原理。原文无受影响版本（学习笔记+题型场景），不设 affected_versions。dedup 全 related/new（top1 cosine 0.90 非同链），dup-scan 无涉及；未给出完整可运行样本，confidence medium 合理。
url: /docs/binary/pwn/stack/binary-pwn-stack-win32-except-handler4-scope-table-forgery-gs-cookie/
draft: false
kb_aliases:
- scopeTable 伪造
- _EH4_SCOPETABLE
- GSCookieOffset
- EHCookieOffset
- ValidateLocalCookies
- FilterFunc 劫持
- SEH cookie 绕过
- ExceptHandler4 利用
---

## 一句话结论

32 位 MSVC 程序发生可控栈溢出时，可覆盖栈上的 SEH 帧与 `_EH4_SCOPETABLE` 指针，伪造一张 scope table：把 `GSCookieOffset` 设为 `0xFFFFFFFE`（-2）使第一条 GS 校验被跳过，再用 `EHCookieOffset/EHCookieXOROffset` 把真实 `__security_cookie` 放到校验位通过第二条检查；随后 `_except_handler4_common` 按伪造的 `ScopeRecord.FilterFunc` 发起调用，异常分发路径先于函数返回，控制流被劫持（指向 shellcode/ROP/命令执行地址）。

## 原理

- **栈上 SEH 帧**：32 位 MSVC 的 `__try/__except` 在栈上生成 `_EH3_EXCEPTION_REGISTRATION`（Next、ExceptionHandler、ScopeTable、TryLevel 共 0x10 字节）；ScopeTable 指向 `_EH4_SCOPETABLE`，其中含 `GSCookieOffset/GSCookieXOROffset/EHCookieOffset/EHCookieXOROffset` 及可变长 `_EH4_SCOPETABLE_RECORD`（EnclosingLevel、FilterFunc、HandlerFunc）。
- **GS 校验**：`ValidateLocalCookies` 计算
  `[ebp+GSCookieOffset] ^ [ebp+GSCookieXOROffset] == __security_cookie`
  与 `[ebp+EHCookieOffset] ^ [ebp+EHCookieXOROffset] == __security_cookie`。
  第一条：伪造 `GSCookieOffset = 0xFFFFFFFE`（= -2）时函数直接跳过该检查；第二条无此短路，必须让两处内存异或等于真实 cookie——将 `EHCookieXOROffset` 设为 0，则 `[ebp+EHCookieOffset]` 位置放泄漏到的 `__security_cookie` 即可。
- **scope table 解密与调用**：`_except_handler4_common` 用 `scopeTable = *securityCookies ^ *(sehFrame+8)` 还原（伪造的 ScopeTable 指针需与 cookie 异或后指向攻击者布局）；之后按 `tryLevel` 计算记录下标，取 `ScopeTableRecord->FilterFunc` 调用，`EnclosingLevel == -2` 时结束循环。伪造记录为 `[EnclosingLevel=-2, FilterFunc=目标地址, ...]`，异常分发第一条就调用攻击者的 FilterFunc。
- **前提**：需要能覆盖 sehFrame（Next/ExceptionHandler/ScopeTable/TryLevel）并泄漏 `__security_cookie`（如通过同一漏洞的任意读、格式化字符串或信息泄露），否则第二条 GS 校验无法通过。
- **64 位差异**：x64 使用表驱动异常（.pdata/UNWIND_INFO）而非栈上 SEH 链；Windows x64 调用约定前四参为 rcx/rdx/r8/r9，涉及 `MOVAPS [rsp+...],xmm0` 的 ROP 需保证 16 字节栈对齐，否则崩溃。

## 触发条件

- 32 位 Windows x86 程序，启用 MSVC SEH（`__try/__except`、`__except_handler4`），存在可写到 sehFrame/ScopeTable 指针的栈溢出或任意写。
- 能泄漏 `__security_cookie` 或持有可用的异或值；程序未启用 SEHOP 或可绕过（伪造链完整性）。
- 可触发异常（越界访问、破坏 canary 后返回、主动非法访问），且 DEP 允许目标地址执行或已用 ROP 绕过。

## 利用步骤

1. 在调试器确认栈帧：`_EXCEPTION_REGISTRATION` 的 Next/ExceptionHandler/ScopeTable/TryLevel 位置，以及 `__security_cookie` 的值。
2. 构造 fake scopeTable：`GSCookieOffset=0xFFFFFFFE`、`GSCookieXOROffset=0`、`EHCookieOffset=<使 ebp+offset 落在可控 cookie 槽的负/正偏移>`、`EHCookieXOROffset=0`；ScopeRecord 首项 `EnclosingLevel=-2`，`FilterFunc` 指向 shellcode/ROP/执行函数。
3. 在 payload 中按 `EHCookieOffset` 位置填入泄漏的 `__security_cookie`（若偏移为负需往前放）。
4. 覆盖 sehFrame：`ScopeTable` 改为 fake 地址（注意 `_except_handler4_common` 会与 cookie 异或还原）；`TryLevel` 保持或伪造为能索引到目标记录的值。
5. 触发异常，`ValidateLocalCookies` 跳过第一条、第二条通过，`FilterFunc` 被调用，控制流劫持。
6. 64 位目标改用表驱动异常思路（覆盖 .pdata/UNWIND_INFO 或走 ROP），注意 MOVAPS 对齐。

## PoC

```python
# scopeTable 伪造（地址/偏移以实际调试为准）
scopeTable = [
    0x0FFFFFFFE,   # GSCookieOffset = -2，跳过第一处 GS 校验
    0,             # GSCookieXOROffset
    0x0FFFFFFCC,   # EHCookieOffset，指向放置 __security_cookie 的槽
    0              # EHCookieXOROffset
]
scopeTable_Record = [
    0xfffffffe,    # EnclosingLevel = -2
    target,        # FilterFunc：shellcode/ROP/system 等
    0
]
sehFrame = [
    next_ptr,          # 原始或伪造
    exception_handler, # 原始 __except_handler4
    fake_scopeTable,   # 伪造 scopeTable 地址
    trylevel           # 索引到目标记录
]
payload = flat(scopeTable + scopeTable_Record)
payload += padding
payload += p32(security_cookie)          # GS：满足 EHCookie 异或校验
payload += flat(sehFrame)                # 覆盖栈上 SEH 帧
```

说明：`FilterFunc` 的调用约定/参数需按 `_EH4_CallFilterFunc` 实际行为调整（直接指向 system 时参数并不可控，通常先跳到 shellcode/ROP）。原文为学习笔记，未给出完整可运行样本。

## 变体与关联

- 关联：[[code-analysis-reverse-windows-gs-seh-overwrite-bypass]]（直接覆盖 handler 指针，不伪造 scope table）；[[code-analysis-reverse-windows-gs-safeseh-combined-two-stage-shellcode]]（SafeSEH 组合绕过）；[[binary-pwn-stack-win32-seh-shortjump-egghunter-gmon]]（SEH 短跳 + egghunter）。
- 变体：不伪造 TryLevel 时保持原始值即可索引第一条记录；ScopeTable 指针也可指向堆/栈上任意可控区域。
- 边界：SEHOP 校验链完整性、SafeSEH 限制 handler 来源、开启 CFG/CET、或无法泄漏 cookie 时不成立。

## 检测与防御

- 检测：调试/审计栈溢出点是否可覆盖 SEH 帧与 scope table 指针；异常分发目标落在栈/堆或非模块地址；`__security_cookie` 相关全局被读取后异常调用 FilterFunc。
- 防御：启用 SafeSEH + SEHOP + /GS + CFG；升级编译器默认异常模型；消除栈溢出；对异常处理路径做完整性校验。
