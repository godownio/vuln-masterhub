---
id: code-analysis-reverse-windows-wow64-ntdll-stub-fixup-off32-relocation
title: WoW64 x86 ntdll 存根 +6 处 FIXUP_OFF32 重定位：ASLR 后内存与磁盘字节必然不同，不做重定位修正的内存比对照会大量误报
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: wow64-ntdll-stub-fixup-off32-relocation-baseline
tags:
- windows
- wow64
- x86
- ntdll
- pe-relocation
- inline-hook-detection
- baseline
- memcmp
- reverse
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1549
  verified_at: '2026-12-25T19:19:13+08:00'
  notes: 已对照原文核对：机制、触发条件、步骤与实测输出一致；无 CVE；affected_versions 留空（文中系统/构建号仅为测试与分析对象版本）。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-wow64-ntdll-stub-fixup-off32-relocation/
draft: false
kb_aliases:
- x86 ntdll 存根重定位
- FIXUP_OFF32
- IMAGE_REL_BASED_HIGHLOW
- _Wow64SystemServiceCall
- WoW64 stub relocation
- ntdll 内存磁盘比对误报
- 57/60 误报
- 重定位修正
---

## 一句话结论

x86/WoW64 的 `ntdll.dll` 系统调用存根形如 `B8 <SSN> BA <offset _Wow64SystemServiceCall@0> FF D2 C2 10 00`，其中 `mov edx, imm32` 的立即数带一条 `FIXUP_OFF32`（`IMAGE_REL_BASED_HIGHLOW`）重定位记录，位于函数偏移 `+6`；ASLR 重基址会把 `+6..+9` 这 4 字节改掉。所以用“内存字节 vs 磁盘原始字节”直接 `memcmp` 做 Hook 检测、干净基准或完整性比对时，必须按 `IMAGE_DIRECTORY_ENTRY_BASERELOC` 对落在目标函数区间内的重定位项加 `delta = 运行时基址 - 镜像默认基址`；否则 x86 下几乎全部存根都会误报（实测关闭修正 57/60 项误报，开启后归零）。x64 存根用固定地址 `0x7FFE0308`（`KUSER_SHARED_DATA`），没有这种镜像重定位。

## 原理

- **x64 存根（步长 `0x20`）**：`4C 8B D1`（mov r10,rcx）`B8 <SSN:4>` `F6 04 25 08 03 FE 7F 01`（test byte ptr [7FFE0308h],1）`75 03`（jnz）`0F 05`（syscall）`C3`（ret）`CD 2E C3`（int 2Eh; ret）。`0x7FFE0308` 是固定映射的只读共享页 `KUSER_SHARED_DATA` 的 `SystemCall` 字段，不是镜像内地址，无论 ntdll 加载到哪里字节都不变。
- **x86/WoW64 存根（步长 `0x10`）**：如 `B8 26 00 00 00`（mov eax,26h）`BA 20 A2 33 4B`（mov edx, offset _Wow64SystemServiceCall@0）`FF D2`（call edx）`C2 10 00`（retn 10h），末尾 `90` 对齐到 0x10。`_Wow64SystemServiceCall` 在镜像默认基址 `0x4B280000` 下是 `0x4B33A220`；`mov edx, imm32` 的立即数从函数 `+6` 开始，这 4 字节在 PE 的 `.reloc` 里登记为 `FIXUP_OFF32`（`IMAGE_REL_BASED_HIGHLOW`，type 3）。
- **重基址后的差异**：以本机磁盘 `SysWOW64\ntdll.dll` 的 `_Wow64SystemServiceCall@0` 值 `0x4B33A310` 为例，实际加载基址 `0x77A70000`，`delta = 0x77A70000 - 0x4B280000 = 0x2C7F0000`，加载器把 `+6` 处的立即数改为 `0x4B33A310 + 0x2C7F0000 = 0x77B2A310`（小端 `10 A3 B2 77`）。ntdll 64KB 对齐使 delta 低 16 位为 0，因此 `+6/+7` 字节不变（`10 A3`）、只有 `+8/+9` 字节变化（磁盘 `33 4B` → 内存 `B2 77`）——结论仍是“内存与磁盘必不同”。
- **实测（`Release|Win32`，运行时基址 `0x77A70000`，走磁盘 PE 回退基准）**：关闭重定位修正后，60 项检测里 57 项被判“字节被篡改（非典型跳转指令）”，差异全部落在存根 `+6..+9` 字段的高位 `+8/+9` 字节；开启修正后 0 项误报。其余 3 项不误报的是使用相对 `call` 的 `NtQueryInformationProcess` 和普通序言 `LdrLoadDll`、`LdrGetProcedureAddress`。
- **为什么 `\KnownDlls32\ntdll.dll` 直接映射不修也对**：`SEC_IMAGE` 视图由内核按系统基址预重定位，与活体一致；真正会全盘误报的是从磁盘路径读取 PE 字节做基准的回退路径（`ImageBase = 0x4B280000` 的磁盘文件与 `0x77A70000` 的活体直接比对）。
- **x86 立即数还有一层结构**：`B8 <imm32>` 的 32 位立即数高 16 位是 WoW64 thunk 索引（例如 `NtTerminateProcess` 的 `B8 2C 00 07 00`，高 16 位为 `0x0007`）；用 `Zw*` 导出表排序求 SSN 时若只取排序下标会丢掉该索引，x86/WoW64 分支应优先从干净存根读取完整 32 位立即数。
- **通用化**：不只 x86 存根，任何含绝对地址立即数（`mov reg, imm32` 指向 .data 或函数）的 x86 系统 DLL 字节在 ASLR 下都会变；字节基线比对要么按重定位修正，要么改用已预重定位的 `SEC_IMAGE` 映射。另需区分“磁盘原始文件字节（按 FOA）”与“内存（按 RVA）”：若直接拿原始文件字节与内存比较，除重定位外还有节对齐/文件头差异，必须先做 RVA↔FOA 转换。

## 触发条件

- 在 x86 或 WoW64（32 位进程运行于 64 位 Windows）上对 `ntdll.dll` 存根做内存 vs 磁盘/文件字节比对，用于 inline hook 检测、脱钩前确认、完整性校验或干净基准生成。
- 基准取自磁盘 PE 字节或未经重定位修正的副本，且比较区间覆盖到函数偏移 `+6..+9`（如比较前 16 字节）。
- 进程发生 ASLR 重基址（实际基址 ≠ `OptionalHeader.ImageBase`，`delta != 0`）。
- x64 进程的 ntdll 存根用固定地址 `0x7FFE0308`，不含此类镜像重定位，不受本坑影响。

## 利用步骤

1. 确认架构：32 位进程 / `SysWOW64` 下 `ntdll.dll` 的镜像默认基址来自 `OptionalHeader.ImageBase`（例 `0x4B280000`）；用 `GetModuleHandle("ntdll.dll")` 或 PEB 取运行时基址，算 `delta = runtimeBase - defaultBase`。
2. 解析 PE：定位 `IMAGE_DIRECTORY_ENTRY_BASERELOC`（数据目录 5），遍历重定位块；对每个 `IMAGE_REL_BASED_HIGHLOW`（type 3，32 位）或 `IMAGE_REL_BASED_DIR64`（type 10）项，若目标 RVA 落在要比较的函数区间 `[funcRva, funcRva+len)` 内，把基准缓冲区对应 4/8 字节加上 `delta`。
3. 或改用 `\KnownDlls\`（x86 用 `\KnownDlls32\`）的 `SEC_IMAGE` 只读映射作为基准（内核已预重定位）；若该路径不可用或被 EDR 影响，再回退到步骤 2。
4. 做 `memcmp(live, baseline_fixed, len)`；只有不一致时才按跳转模式/SSN 进一步判定是否 Hook。
5. 若用 `Zw*` 导出表排序求 SSN（x86/WoW64），对每个 `Zw*` 存根优先读 `mov eax, imm32` 的完整 32 位立即数（含高 16 位 thunk 索引），不要直接用排序下标。

## PoC

```c
// 对“按 RVA 布局的基准缓冲区（mem）”修正落在一段 RVA 区间内的重定位项
// 说明：基准缓冲区需是内存布局（SEC_IMAGE 映射或手动按 RVA 拼好的副本）；
// 若你只有原始文件字节，先用 RVA->FOA 转换取出目标函数字节后再修正。
static void apply_reloc_to_range(BYTE *mem, DWORD funcRva, DWORD len,
                                 ULONG_PTR delta) {
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)mem;
    IMAGE_NT_HEADERS *nt  = (IMAGE_NT_HEADERS *)(mem + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY dir =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (!dir.VirtualAddress || !dir.Size) return;
    BYTE *p = mem + dir.VirtualAddress, *end = p + dir.Size;
    while (p + sizeof(IMAGE_BASE_RELOCATION) <= end) {
        IMAGE_BASE_RELOCATION *blk = (IMAGE_BASE_RELOCATION *)p;
        if (!blk->SizeOfBlock) break;
        WORD *entries = (WORD *)(blk + 1);
        int n = (blk->SizeOfBlock - sizeof(*blk)) / sizeof(WORD);
        for (int i = 0; i < n; i++) {
            WORD type = entries[i] >> 12, off = entries[i] & 0x0FFF;
            DWORD rva = blk->VirtualAddress + off;
            if (rva < funcRva || rva + 4 > funcRva + len) continue;
            if (type == IMAGE_REL_BASED_HIGHLOW)
                *(DWORD *)(mem + rva) += (DWORD)delta;
            else if (type == IMAGE_REL_BASED_DIR64)
                *(ULONG_PTR *)(mem + rva) += delta;
        }
        p += blk->SizeOfBlock;
    }
}
// 调用：delta = (ULONG_PTR)GetModuleHandleW(L"ntdll.dll") - nt->OptionalHeader.ImageBase;
// 之后 memcmp((BYTE*)ntdll + funcRva, mem + funcRva, len) 得到真实差异。
```

## 变体与关联

- 其它会变的 x86 存根字段：`mov ecx, imm32`/`push imm32` 引用镜像内地址的存根、以及 `KUSER_SHARED_DATA` 以外凡带绝对地址的立即数；应通用地按 BASERELOC 处理而不是只特判 `+6`。
- 逆向分析时对照两种存根：x86 步长 `0x10`、SSN 是 32 位立即数（高 16 位 thunk 索引）；x64 步长 `0x20`、SSN 为纯 32 位立即数、`test [7FFE0308]` 决定 `syscall`/`int 2Eh`。
- 关联：[[pentest-c2-freshycalls-export-sort-ssn]]（`Zw*` 导出排序求 SSN；x86 适配需保留完整立即数）、[[pentest-c2-ntdll-text-remap-disk-clean-copy-unhook]]（用磁盘 `SEC_IMAGE` 映射脱钩）、[[code-analysis-reverse-windows-pe-import-reloc-parser]]、[[code-analysis-reverse-windows-pe-export-directory-eat-name-ordinal-resolve]]（PE 解析）。
- 误报边界：比较区间不覆盖重定位项、或 `delta == 0` 时不触发；`KnownDlls` 的 `SEC_IMAGE` 视图已预重定位也不触发。

## 检测与防御

- **检测器正确性**：实现内存-磁盘 ntdll 比对前，先统计目标函数区间内的 BASERELOC 项并按 `delta` 修正；用 `\KnownDlls32\` 基准做交叉验证；记录修正前后的差异，避免把重定位差异当成 Hook。
- **防守方实现建议**：x64/x86 分别建模存根；比对不一致时再以跳转模式/SSN 变化做二次确认；对 ntdll 代码页做页权限与完整性校验（同样要按重定位处理）。
- **利用面评估**：该细节本身不是攻击手法，但“检测器漏做重定位”会把大量正常差异淹没在告警里（57/60 误报），既可能造成告警疲劳，也可能让真正的 inline hook 被噪声掩盖；评估检测工具时应把该坑作为必查项。
- **缓解**：已知的环境版本/构建号匹配后再比字节；对不确定版本改用结构模型（stub 骨架特征 + SSN 一致性）而非原始字节全等。
