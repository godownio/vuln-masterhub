---
id: code-analysis-reverse-windows-knowndlls-handle-hijack-ppl-unsigned-dll-injection
title: KnownDlls 目录句柄劫持注入 PPL：改写 LdrpKnownDllDirectoryHandle 低位指向伪造 KnownDlls 目录，借 LDR 按名映射未签名 DLL 执行 DllMain
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: knowndlls-handle-hijack-ppl-unsigned-dll-injection
tags:
- windows
- knowndlls
- ppl
- dll-injection
- ldr
- handle-table
- protected-process
- code-injection
- x64
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1410
  verified_at: '2026-12-20T06:34:47+08:00'
  notes: 已对照原文全文与截图核对：LdrpFindKnownDll/LdrpInitializeProcess 代码片段与原文一致；图07 句柄表（Fake KnownDlls 0x104/0x108、\KnownDlls 0x10108）与卡片一致，32 位 0 写 &LdrpKnownDllDirectoryHandle+2 清 bits16-47 得 0x108 与原文表述及图示自洽；PP 禁用 KnownDlls、PPL 可用的条件与原文一致；原文未给完整 PoC，卡片已注明；原文无受影响版本区间表述，未设 affected_versions
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-knowndlls-handle-hijack-ppl-unsigned-dll-injection/
draft: false
kb_aliases:
- KnownDlls 注入 PPL
- LdrpKnownDllDirectoryHandle 劫持
- KnownDlls 目录劫持
- LdrpFindKnownDll
- PPL 未签名 DLL 注入
- KnownDlls 句柄覆盖
---

## 一句话结论

PPL（Protected Process Light）进程仍会从 `\KnownDlls` 目录按名加载 DLL（完整保护的 PP 则禁用 KnownDlls）；LDR 的 `LdrpFindKnownDll` 以全局句柄 `LdrpKnownDllDirectoryHandle` 作为根目录调用 `NtOpenSection`，而 KnownDlls 的签名检查只发生在节创建时、映射时不再检查。攻击者若能把自建对象目录（内含以目标 DLL 名命名的未签名镜像节）的句柄继承进目标 PPL 进程并拥有任意零写，就能把 `LdrpKnownDllDirectoryHandle` 的低位改成指向该伪目录句柄，再诱导按名加载 DLL，使未签名 DLL 被映射进 PPL 并执行 DllMain。

## 原理

- **KnownDlls 解析路径**：`LdrpFindKnownDll(DllName, SectionHandle)` 构造 `OBJECT_ATTRIBUTES` 时把 `RootDirectory` 设为 `LdrpKnownDllDirectoryHandle`，只给文件名调 `NtOpenSection(SectionHandle, SECTION_ALL_ACCESS, &ObjectAttributes)`；该全局句柄在 `LdrpInitializeProcess` 中用 `NtOpenDirectoryObject("\\KnownDlls")` 打开。
- **PP 与 PPL 的差别**：`LdrpInitializeProcess` 检查 PEB——仅当 `peb->IsProtectedProcess && !peb->IsProtectedProcessLight`（完全 PP）时把 `LdrpKnownDllDirectoryHandle` 置空（禁用 KnownDlls）；PPL 进程中该句柄正常打开并被使用。
- **签名检查时机**：KnownDlls 里是预先创建的节对象；代码签名在节创建时校验，之后从 KnownDlls 映射映像时不再检查签名。因此只要让 LDR 从攻击者控制的目录解析到同名节，就能把未签名 DLL 映射进受保护进程并调用 DllMain，无需注入线程、ROP 或绕过 CFG。
- **句柄继承与预填**：目标进程创建时攻击者可以让它继承任意句柄（自建对象目录 `FakeKnownDlls`，内含以目标 DLL 名命名的未签名 DLL 镜像节）。同时通过预填新进程的句柄表，使假 KnownDlls 目录句柄与真实 `\KnownDlls` 句柄的低 16 位相同（原文图示：假句柄 0x104/0x108… 与真 `\KnownDlls` 0x10108 低 16 位同为 0x0108）。
- **改写全局句柄**：用 COM 类型混淆取得的任意零写（`ICorSvcPooledWorker::CanReuseProcess` 的 `[out] long*`→`[in] long*`，向任意地址写 32 位 0），把写落点放在 `&LdrpKnownDllDirectoryHandle + 2`（清 bits 16–47），`0x10108` 就被改成 `0x108`，指向攻击者的假 KnownDlls 目录句柄。
- **触发加载**：再通过同一 COM 方法发送自定义封送对象诱导目标进程按名加载 DLL；`LdrpFindKnownDll` 在假目录里找到攻击者的节 → 映射未签名 DLL → DllMain 在 PPL 上下文中执行，取得任意代码执行。
- **边界**：目标若是完整 PP，KnownDlls 被禁用；不能继承句柄/预填句柄表、没有任意写、或无法驱动 DLL 按名加载时，本手法不成立。

## 触发条件

- 目标进程为 PPL（不是完整 PP），且运行中会按名加载 DLL（或攻击者能经 COM 等方法诱导其按名加载）。
- 攻击者能在目标进程创建时控制继承句柄（自建对象目录句柄 + 未签名 DLL 的节），并能预填句柄表使伪句柄低 16 位与 `\KnownDlls` 句柄一致。
- 攻击者已在该 PPL 进程内具有任意写/零写能力（如 COM 类型库类型混淆的 `[out] long*`→`[in] long*` 零写）。
- 能触发目标进程的 DLL 加载逻辑（如再次调用同一 COM 方法，发送自定义封送对象）。

## 利用步骤

1. 创建对象目录（伪 `KnownDlls`），在其中创建以目标 DLL 名命名的节对象，指向攻击者的未签名 DLL 镜像。
2. 以继承句柄方式启动/进入目标 PPL 进程（例：按 MSCORSVW 命令行参数启动并自带管道），让该目录句柄被继承进进程；通过预填句柄表使伪目录句柄与 `\KnownDlls` 句柄低 16 位相同（图示 0x108 vs 0x10108）。
3. 通过 COM 类型混淆的任意零写，向 `LdrpKnownDllDirectoryHandle + 2` 写 32 位 0，把真实句柄 `0x10108` 清成 `0x108`（即伪目录句柄）。
4. 通过同一 COM 方法发送自定义封送对象，诱导目标进程按名加载该 DLL。
5. `LdrpFindKnownDll` 经 `NtOpenSection` 在假目录中找到攻击者的节；LDR 把未签名 DLL 映射进进程并调用其 DllMain，在 PPL 中获得代码执行。
6. 在该 PPL 代码执行基础上继续后续提级（见关联卡）。

## PoC

原文为机制披露与图示，未给出完整可执行 PoC 代码；核心代码/数据如下：

```c
// LdrpFindKnownDll：以 LdrpKnownDllDirectoryHandle 为根目录打开 KnownDlls 节
NTSTATUS LdrpFindKnownDll(PUNICODE_STRING DllName, HANDLE *SectionHandle) {
    if (!LdrpKnownDllDirectoryHandle)
        return STATUS_DLL_NOT_FOUND;
    OBJECT_ATTRIBUTES ObjectAttributes;
    InitializeObjectAttributes(&ObjectAttributes, &DllName,
        OBJ_CASE_INSENSITIVE, LdrpKnownDllDirectoryHandle, nullptr);
    return NtOpenSection(SectionHandle, SECTION_ALL_ACCESS, &ObjectAttributes);
}

// LdrpInitializeProcess：完整 PP 禁用 KnownDlls，PPL 不禁用
if (peb->IsProtectedProcess && !peb->IsProtectedProcessLight)
    LdrpKnownDllDirectoryHandle = nullptr;
else
    NtOpenDirectoryObject(&LdrpKnownDllDirectoryHandle,
        DIRECTORY_QUERY | DIRECTORY_TRAVERSE, /* \KnownDlls */ ...);
```

```text
句柄表（原文图示）：
  0x104   Fake KnownDlls (...)
  0x108   Fake KnownDlls       <- 与 \KnownDlls 低 16 位一致（0x0108）
  ...
  0x10000 First Handle
  0x10108 \KnownDlls           <- 真实全局句柄
用 32 位 0 写 &LdrpKnownDllDirectoryHandle + 2（清 bits 16..47）：0x10108 -> 0x108
随后诱导按名加载 -> LDR 从伪目录映射未签名 DLL -> DllMain 在 PPL 内执行
```

## 变体与关联

- **前置**：[[code-analysis-reverse-windows-com-typelib-proxy-type-confusion-arbitrary-write]]（提供 `[in] long*` 任意零写与跨进程 COM 调用入口）。
- **后续**：[[code-analysis-reverse-windows-ppl-cached-signing-level-ntcreatesection-cve-2018-8449]]（以 PPL 代码执行为跳板继续提升签名级别）。
- **变体**：任何能改写 LDR 已知 DLL 根目录句柄/其他全局写目标的任意写都可实现类似效果；对完整 PP 因 KnownDlls 被禁用不成立。
- **边界**：进程未继承攻击者句柄、句柄值/预填不能对齐低 16 位、无任意写、DLL 名不在伪目录中或按完整路径加载时失效。

## 检测与防御

- **检测**：PPL 进程加载的模块不在系统 `\KnownDlls` 目录节中或模块路径/名称不符；PPL 进程的 LDR 全局句柄（`LdrpKnownDllDirectoryHandle`）被改写；目标进程句柄表存在自建对象目录/匿名节对象；未签名模块映像被载入受保护进程。
- **防御**：使用完整保护 PP 模式（禁用 KnownDlls）；避免向低权限方提供可继承任意句柄的特权/PPL 进程创建路径（最小化句柄继承）；限制普通用户创建可运行 PPL 的进程并传入未验证句柄；对 PPL 进程加载的模块做签名与路径校验；监控 LDR 关键全局变量完整性与异常模块加载。
