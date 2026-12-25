---
id: code-analysis-reverse-anti-debug-entry-byte-scan-0xcc-cd03-e9-ff25-incremental-link
title: 入口字节扫描软件断点/Hook：查核心函数首字节 0xCC 或 CD 03（INT3），遇 0xE9 增量链接跳转桩先跟 rel32 到真实函数体；注意 MSVC 短函数末尾 0xCC 对齐填充与 FF 25 14 字节跳板
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: entry-byte-scan-0xcc-cd03-e9-ff25-incremental-link
tags:
- windows
- anti-debug
- software-breakpoint
- int3
- 204
- incremental-link
- inline-hook
cve: []
severity: low
confidence: high
status: draft
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-entry-byte-scan-0xcc-cd03-e9-ff25-incremental-link/
draft: false
kb_aliases:
- AD_DetectSoftwareBreakpoint
- 0xCC 入口扫描
- CD 03 双字节 INT3
- E9 增量链接跳转桩
- FF 25 14 字节跳板
- 软件断点扫描误报
---

## 一句话结论

软件断点把目标字节改写成 `0xCC`（单字节 `INT 3`）或 `CD 03`（双字节 `INT 3`），入口 Hook 常把函数开头改成 `E9 rel32`（±2GB 相对跳转）或 `FF 25 00 00 00 00 + 8 字节目标`（14 字节跳板）。原文的 `AD_DetectSoftwareBreakpoint` 对核心反调试函数入口逐字节扫描：先看 `pCode[0]` 是否 `0xCC` 或 `CD 03`，遇到 VS Debug 增量链接生成的 `0xE9` 跳转桩先按 `rel32` 跟到真实函数体再查；扫描必须用 `__try/__except` 兜底，且不要盲目往短函数后面扫固定长度（MSVC 会用 `0xCC` 填满 16 字节对齐边界）。

## 原理

- **软件断点特征**：`0xCC`（`int 3`）是单字节软件断点；`CD 03` 是双字节 `INT 3`（正常编译器几乎不会生成）。
- **入口 Hook 特征**：`E9 rel32` 是 5 字节相对 `JMP`（±2GB），`FF 25 00 00 00 00` + 8 字节地址是 14 字节间接 `JMP` 跳板，`FF 15` 是间接 `CALL`；跨大地址 Inline Hook 基本用 `FF 25` 那套。
- **增量链接的 E9 跳转桩**：VS Debug 模式默认开增量链接（ILT），取函数地址拿到的可能是 `E9 xx xx xx xx` 跳转桩，不能当成 inline hook——先按 `rel32` 跳到真实函数体再检查首字节。
- **短函数 0xCC 对齐填充误报**：MSVC 会用 `0xCC` 把函数末尾填到 16 字节对齐边界；只扫函数入口首字节可以避免，扫前 16 字节会把 4 字节短函数（如 `lea eax,[rcx+rdx]; ret`）误判为断点。
- **入口检查防 Hook**：调用关键 API 前先看 `kernel32.dll` 里函数开头有没有被改成 `0xE9`/`0xE8`/`0xCC`/`FF 25`，再调 API，最后自己直接读一次 PEB，避免 API 被 inline hook 伪造返回值。
- **异常兜底**：读函数地址可能触发访问违例，`__try/__except` 中异常按"检测到"处理。

## 触发条件

- 目标为 Windows PE，启动/关键路径中对核心反调试函数入口做字节扫描。
- 分析者用软件断点（0xCC / CD 03）或入口 Inline Hook 调试。
- 样本在 Debug 增量链接构建下运行时可能出现 E9 跳转桩，需要跟桩。
- 分析者能在扫描前恢复原字节、改用硬件断点，或 patch 扫描/比较。

## 利用步骤

1. 在样本中搜 `0xCC`、`0xCD`、`0xE9`、`0xFF 0x25` 等字节比较与循环。
2. 在扫描函数处下断，确认被扫描的函数地址列表与比较逻辑。
3. 分析时绕过：用硬件断点代替软件断点；下断前恢复原字节；或 patch 扫描函数返回 0。
4. 若样本在函数入口扫描前先检查 `kernel32.dll` 入口 Hook，需确保 API 未被改（或同时处理入口检查）。

## PoC

原文 `ad_breakpoints.c` 兼容 VS Debug 增量链接的软件断点检测：

```c
// 检查核心反调试函数入口有没有被下 0xCC 软件断点或入口 Hook
int AD_DetectSoftwareBreakpoint(void)
{
    __try {
        PVOID checkAddrs[] = {
            (PVOID)AD_DetectSoftwareBreakpoint,
            (PVOID)AntiDebug_RunAllChecks,
            (PVOID)AD_DetectIsDebuggerPresent,
            (PVOID)AD_DetectProcessDebugPort
        };

        for (size_t i = 0; i < sizeof(checkAddrs) / sizeof(checkAddrs[0]); i++) {
            BYTE* pCode = (BYTE*)checkAddrs[i];
            if (!pCode) continue;

            // Debug 模式下函数地址可能指向增量链接的 E9 跳转桩，顺着跳到真实函数体
            if (pCode[0] == 0xE9) {
                INT32 rel = *(INT32*)(pCode + 1);
                pCode = pCode + 5 + rel;
            }
            if (pCode[0] == 0xCC || (pCode[0] == 0xCD && pCode[1] == 0x03)) {
                return 1;
            }
        }
        return 0;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return 1;
    }
}
```

## 变体与关联

- **函数级 CRC 校验和**：逐字节累加函数体与 `g_origCrc` 比较，见 [[code-analysis-reverse-anti-debug-software-breakpoint-function-crc-checksum]]。
- **动态异常/TF/RDTSC 家族**：见 [[code-analysis-reverse-anti-debug-exception-timing-checksum-bypass]]。
- **硬件断点检测**：见 [[code-analysis-reverse-anti-debug-hardware-breakpoint-getthreadcontext-dr-mhook-ntgetcontextthread]]。
- **内存断点快照**：见 [[code-analysis-reverse-anti-debug-memory-breakpoint-executable-page-snapshot-page-guard]]。

## 检测与防御

- **检测特征**：对核心函数入口读首字节判 `0xCC`/`CD 03`；遇 `0xE9` 跟 `rel32` 再查；API 入口检查 `0xE9`/`0xE8`/`0xCC`/`FF 25`；`__try/__except` 兜底。
- **分析侧绕过**：用硬件断点（不改字节）；下断前备份/恢复原字节；patch 扫描函数或比较分支。
- **误报注意**：Debug 增量链接的 `E9` 跳转桩要跟到真实函数体；不要往短函数后扫固定 16 字节（MSVC 用 `0xCC` 对齐填充）；`CD 03` 在正常代码几乎不出现。
- **对抗升级**：样本可把入口扫描与 CRC 校验、硬件断点检测组合使用。
