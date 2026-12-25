---
id: code-analysis-reverse-windows-definedosdevice-basesrv-global-symlink-knowndlls-dll-hijack-system
title: DefineDosDevice 全局符号链接创建（CSRSS BaseSrvDefineDosDevice）+ KnownDlls 劫持：\GLOBAL??\ 下可 DELETE 的符号链接令 IsGlobalSymbolicLink 成立、关闭调用者模拟并改写设备名为 \GLOBAL??\GLOBALROOT\...，CSRSS 以 SYSTEM/PPL 在 \KnownDlls 创建指向攻击者节对象的符号链接，特权服务 LoadLibrary 加载任意 DLL 提权到 SYSTEM
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: definedosdevice-basesrv-global-symlink-knowndlls-dll-hijack-system
tags:
- windows
- privilege-escalation
- definedosdevice
- csrss
- basesrv
- knowndlls
- symbolic-link
- globalroot
- ppl
- dll-hijack
- object-manager
- lpe
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1434
  verified_at: '2026-12-20T18:19:17+08:00'
  notes: 已对照原文核对：DefineDosDevice→CSRSS BASESRV.DLL BaseSrvDefineDosDevice 实现、\??\ 前缀不校验驱动器号、IsGlobalSymbolicLink（NtQueryObject+RtlPrefixUnicodeString L"\GLOBAL??\"）、is_global 关模拟并改写 \GLOBAL??\<name>、NtCreateSymbolicLinkObject/NtMakePermanentObject、6 步利用链（\GLOBAL??\KnownDlls 目录→TAPI32.DLL 链接→用户 DOS 设备 GLOBALROOT→DefineDosDevice→\KnownDlls\TAPI32.DLL→Diagnostics Hub LoadLibrary）与原文一致；伪代码 ④ 处原文印 CsrRevertToSelf 与正文叙述矛盾，卡内按正文语义写作模拟调用者并已注明；KnownDlls 进程信任标签（图 02：ProtectedLight-WinTcb、S-1-19-512-8192、Mask 00020003）一致；未复现
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-definedosdevice-basesrv-global-symlink-knowndlls-dll-hijack-system/
draft: false
kb_aliases:
- DefineDosDevice 提权
- BaseSrvDefineDosDevice
- IsGlobalSymbolicLink
- KnownDlls 符号链接劫持
- \GLOBAL??\KnownDlls
- GLOBALROOT 符号链接
- KnownDlls DLL 劫持
- 任意全局符号链接创建
- DefineDosDevice KnownDlls
---

## 一句话结论

`\KnownDlls` 以 `NAME.DLL` 形式存放系统 DLL 的命名图像节对象：程序对 SYSTEM32 内 DLL 调用 `LoadLibrary` 时先查 KnownDlls，存在既有节就直接使用而不是从磁盘新建。KnownDlls 受进程信任标签保护（`TRUST LEVEL\ProtectedLight-WinTcb`，仅 PPL TCB 及以上可写），普通管理员也写不进。`DefineDosDevice` 的实现不在调用者进程，而在当前会话的 CSRSS 服务（`BASESRV.DLL` 的 `BaseSrvDefineDosDevice`）：它把 `\??\` 前缀直接拼到 `lpDeviceName` 上且从不校验其是否为驱动器号；当同名符号链接已存在、能以 DELETE 打开且对象名以 `\GLOBAL??\` 开头时（`IsGlobalSymbolicLink`），代码关闭模拟调用者并把设备名改写为 `\GLOBAL??\<name>`，随后以 CSRSS 的身份（SYSTEM，且 CSRSS 运行在最高级 PPL）调用 `NtCreateSymbolicLinkObject` 创建永久符号链接。配合任意对象目录创建原语在 `\GLOBAL??` 下建目录并放入同名链接，即可让 CSRSS 在 `\KnownDlls` 创建指向攻击者可写节对象的符号链接；再诱导特权服务（如 Diagnostics Hub）以该 DLL 名 `LoadLibrary`，任意 DLL 即被加载进特权进程，本地提权到 SYSTEM。

## 原理

- **KnownDlls 机制**：`\KnownDlls` 对象目录包含 `NAME.DLL` 形式的命名图像节对象列表。程序对 SYSTEM32 目录内的 DLL 调用 `LoadLibrary` 时，加载器先检查 KnownDlls 中是否已有该镜像节，存在就加载它而不是新建节对象（原文提到 Diagnostics Hub 服务会映射节，而不是磁盘上的文件）。KnownDlls 只能由管理员写入；PPL 进程仍然使用 KnownDlls，因此只要能添加新条目就能把代码注入受保护进程。
- **进程信任标签**：为防止这种针对 PPL 的攻击，Windows 用进程信任标签标记 KnownDlls 目录，阻止除最高级别 PPL 进程以外的所有进程写入。PowerShell 查看 `\KnownDlls` 的 `SecurityDescriptor.ProcessTrustLabel` 得到 `User: TRUST LEVEL\ProtectedLight-WinTcb`、`Sid: S-1-19-512-8192`、`Mask: 00020003`（「Limits access to PPL level TCB and above」）；普通管理员执行 `New-NtSection \KnownDlls\ABC.DLL -Size 4096` 返回 `0xC0000022 (Access Denied)`。CSRSS 实际上就作为最高级别 PPL 运行，所以去掉模拟后以 CSRSS 的进程身份即可对 KnownDlls 取得完全访问。
- **DefineDosDevice 的实现**：该 Win32 API 用于定义新的 DOS 驱动器号（用途类似 SUBST），参数为标志、设备名前缀（如 `X:`）与目标设备。在现代 Windows 上，它会在用户自己的 DOS 设备对象目录中创建对象管理器符号链接（普通低权限用户可写）。但实现不在调用者进程内，而是通过 RPC 调用当前会话的 CSRSS 服务，即 `BASESRV.DLL` 中的 `BaseSrvDefineDosDevice`。走特权服务的主要原因是它允许创建「永久」符号链接——当链接对象的所有句柄都关闭时链接不会被删除；通常创建永久命名的内核对象需要 `SeCreatePermanentPrivilege`，普通用户没有，而 CSRSS 有。
- **不校验驱动器号 + `\??\` 前缀**：实现把 `\??\` 前缀加到 `lpDeviceName` 再传给 `NtCreateSymbolicLinkObject`，从不验证它是不是驱动器号。例如指定 `GLOBALROOT\RPC Control\ABC`，内核会解析完整路径、经 `GLOBALROOT`（返回对象命名空间根的特殊符号链接）最终在 `\RPC Control\ABC` 创建符号链接——即可以指定任意对象路径。
- **BaseSrvDefineDosDevice 流程**（原文伪代码）：
  1. 拼出 `device_name = "\??\" + lpDeviceName`，先模拟调用者并以 DELETE 访问 `NtOpenSymbolicLinkObject` 尝试打开同名符号链接（API 支持重定义已有链接）；
  2. 打开成功时调用 `IsGlobalSymbolicLink(handle)`：`NtQueryObject(ObjectNameInformation)` 取对象名，用 `RtlPrefixUnicodeString` 判断是否以 `\GLOBAL??\` 开头；若是，置 `is_global = TRUE`；
  3. `is_global` 时：`enable_impersonation = FALSE`，把设备名改写为 `\GLOBAL??\<lpDeviceName>`；随后 `NtMakeTemporaryObject` 删除旧链接、`NtClose`；
  4. 默认路径（无链接或非全局链接）：创建前模拟调用者（低权限用户），所以只能建在用户可写的位置；全局分支 `enable_impersonation = FALSE`，创建时不模拟调用者，于是以 CSRSS 的进程身份（SYSTEM，最高级 PPL）创建（原文正文叙述为「模拟调用者④、创建⑤、恢复模拟⑥」，原文伪代码此处的函数名系笔误，按正文语义理解）；
  5. `NtCreateSymbolicLinkObject` 成功后 `NtMakePermanentObject` 使对象永久化。
- **完整利用链**（原文步骤）：
  1. 用任意对象目录创建原语（见关联卡：AppInfo/CreateAppContainerToken）创建目录 `\GLOBAL??\KnownDlls`（用户对该目录有完全访问）；
  2. 在新目录中创建一个以要劫持的 DLL 命名的符号链接，例如 `TAPI32.DLL`，此链接的目标无关紧要；
  3. 在用户的 DOS 设备目录中创建名为 `GLOBALROOT`、指向 `\GLOBAL??` 的符号链接——调用者经用户 DOS 设备目录访问它时，会遮蔽真正的 GLOBALROOT 符号链接对象；
  4. 调用 `DefineDosDevice`，设备名 `GLOBALROOT\KnownDlls\TAPI32.DLL`，目标路径为用户可创建节对象的位置：
     - a. CSRSS 打开 `\??\GLOBALROOT\KnownDlls\TAPI32.DLL`：`\??` 在调用者上下文指向用户的 DOS 设备目录，经刚建的 GLOBALROOT 链接解析为 `\GLOBAL??\KnownDlls\TAPI32.DLL`——这是攻击者控制、用户可完全访问的链接，能成功打开且对象名以 `\GLOBAL??\` 开头，被视为全局，禁用模拟；
     - b. CSRSS 把路径改写为 `\GLOBAL??\GLOBALROOT\KnownDlls\TAPI32.DLL`，这次 `GLOBALROOT` 是真正的全局链接（回到根），于是不模拟调用者、以 SYSTEM 身份在 `\KnownDlls\TAPI32.DLL` 创建具有任意目标路径的永久符号链接；
  5. 在目标位置为任意 DLL 创建映像节对象，然后诱导特权服务（如 Diagnostics Hub）以 `TAPI32.DLL` 的路径调用 `LoadLibrary`，强制将其加载到特权服务进程中；
  6. 特权进程内代码执行 → 本地提权（对 PPL 进程同样成立：PPL 仍使用 KnownDlls，而 CSRSS 的最高级 PPL 身份可写受信任标签保护的 KnownDlls）。
- **作者备注**：DefineDosDevice 这一行为本身不被视为漏洞（未上报），自 Windows XP 起就存在，可能有程序依赖它；修复落在 AppInfo 侧（2018 年 6 月补丁新增 `CreateAppContainerTokenForUser`），旧 `CreateAppContainerToken` 代码路径仍可利用。

## 触发条件

- 拥有任意对象目录创建原语（如 AppInfo/`CreateAppContainerToken` 缺陷），能在 `\GLOBAL??` 下创建用户可完全访问的目录。
- 本地普通用户能调用 `DefineDosDevice`（在用户自己的 DOS 设备目录创建符号链接）。
- 存在特权服务（如 Diagnostics Hub）会按名对某系统 DLL（示例 `TAPI32.DLL`）调用 `LoadLibrary` 并走 KnownDlls 解析。
- 目标未打 2018 年 6 月 AppInfo 修复补丁（否则缺少任意对象目录创建原语）。
- 目标进程中该 DLL 通过 KnownDlls 解析（按完整路径加载等不经 KnownDlls 的情况不成立）。

## 利用步骤

1. 通过任意对象目录创建原语（AppInfo/CreateAppContainerToken 缺陷）创建对象目录 `\GLOBAL??\KnownDlls`，并保留用户的完全访问权限。
2. 在该目录中创建以目标 DLL 命名的符号链接（如 `TAPI32.DLL`），目标任意。
3. 在用户的 DOS 设备目录创建符号链接 `GLOBALROOT` → `\GLOBAL??`（可用 `DefineDosDevice` 以低权限身份完成，或其它用户可写目录内的链接方式），遮蔽真正的 GLOBALROOT。
4. 用 `DefineDosDevice` 指定设备名 `GLOBALROOT\KnownDlls\TAPI32.DLL`、目标路径为用户可写位置；CSRSS 会将旧链接视为全局、关闭模拟、改写路径为 `\GLOBAL??\GLOBALROOT\KnownDlls\TAPI32.DLL`，以 SYSTEM 在 `\KnownDlls\TAPI32.DLL` 创建指向该目标路径的永久符号链接。
5. 在目标位置为任意 DLL 创建映像节（Section）对象；诱导特权服务（如 Diagnostics Hub）按 `TAPI32.DLL` 路径 `LoadLibrary`，使该 DLL 被映射进特权服务。
6. 在特权进程中执行代码，完成本地提权到 SYSTEM；同一手法也可用于向仍使用 KnownDlls 的 PPL 进程注入。

## PoC

原文给出的 BaseSrvDefineDosDevice 伪代码与 IsGlobalSymbolicLink（按原文整理；④ 处原文伪代码印为 `CsrRevertToSelf()`，与原文正文「模拟调用者④…恢复模拟⑥」矛盾，此处按正文语义写作模拟调用者）：

```c
NTSTATUS BaseSrvDefineDosDevice(DWORD dwFlags, LPCWSTR lpDeviceName, LPCWSTR lpTargetPath) {
    WCHAR device_name[];
    snwprintf_s(device_name, L"\\??\\%s", lpDeviceName);       // 直接拼 \??\ 前缀，不校验是否驱动器号
    UNICODE_STRING device_name_ustr;
    OBJECT_ATTRIBUTES objattr;
    RtlInitUnicodeString(&device_name_ustr, device_name);
    InitializeObjectAttributes(&objattr, &device_name_ustr, OBJ_CASE_INSENSITIVE);

    BOOLEAN enable_impersonation = TRUE;
    CsrImpersonateClient();
    HANDLE handle;
    NTSTATUS status = NtOpenSymbolicLinkObject(&handle, DELETE, &objattr);   // ① 尝试打开同名链接
    CsrRevertToSelf();

    if (NT_SUCCESS(status)) {
        BOOLEAN is_global = FALSE;
        IsGlobalSymbolicLink(handle, &is_global);                            // ② 对象名以 \GLOBAL??\ 开头？
        if (is_global) {
            enable_impersonation = FALSE;                                    // ③ 不再模拟调用者
            snwprintf_s(device_name, L"\\GLOBAL??\\%s", lpDeviceName);       //    改写设备名
            RtlInitUnicodeString(&device_name_ustr, device_name);
        }
        NtMakeTemporaryObject(handle);                                       //    删除旧链接
        NtClose(handle);
    }

    if (enable_impersonation) {
        CsrImpersonateClient();                                              // ④ 默认路径：模拟调用者(低权限)
    }
    UNICODE_STRING target_name_ustr;
    RtlInitUnicodeString(&target_name_ustr, lpTargetPath);
    status = NtCreateSymbolicLinkObject(&handle, MAXIMUM_ALLOWED, objattr, target_name_ustr);  // ⑤
    if (enable_impersonation) {
        CsrRevertToSelf();                                                   // ⑥ 恢复模拟
    }
    if (NT_SUCCESS(status)) {
        status = NtMakePermanentObject(handle);                              // ⑦ 永久化
        NtClose(handle);
    }
    return status;
}

void IsGlobalSymbolicLink(HANDLE handle, BOOLEAN* is_global) {
    BYTE buffer[0x1000];
    NtQueryObject(handle, ObjectNameInformation, buffer, sizeof(buffer));
    UNICODE_STRING prefix;
    RtlInitUnicodeString(&prefix, L"\\GLOBAL??\\");
    *is_global = RtlPrefixUnicodeString(&prefix, (PUNICODE_STRING)buffer);
}
```

利用步骤汇总（原文）：

```text
1. 用任意对象目录创建原语创建目录 \GLOBAL??\KnownDlls
2. 在该目录创建符号链接 TAPI32.DLL（目标无关紧要）
3. 在用户 DOS 设备目录创建 GLOBALROOT -> \GLOBAL?? 的符号链接
4. DefineDosDevice(设备名 "GLOBALROOT\KnownDlls\TAPI32.DLL", 目标=用户可写位置)
   → CSRSS: 打开 \??\GLOBALROOT\KnownDlls\TAPI32.DLL → \GLOBAL??\KnownDlls\TAPI32.DLL（全局，禁模拟）
   → 改写为 \GLOBAL??\GLOBALROOT\KnownDlls\TAPI32.DLL → 以 SYSTEM 创建 \KnownDlls\TAPI32.DLL -> 目标
5. 目标位置创建该 DLL 的映像节对象；诱导特权服务（如 Diagnostics Hub）LoadLibrary("TAPI32.DLL")
6. 特权服务加载攻击者 DLL → SYSTEM
```

已知环境证据（原文截图）：对象命名空间根下可见 `GLOBAL??`、`KnownDlls`（内含 advapi32.dll、kernel32.dll 等 Section 对象）、`KnownDlls32`、`RPC Control` 等；PowerShell 对 `\KnownDlls` 安全描述符的 `ProcessTrustLabel` 显示 `TRUST LEVEL\ProtectedLight-WinTcb`、`S-1-19-512-8192`、`Mask 00020003`。

## 变体与关联

- 前置：[[code-analysis-reverse-windows-arbitrary-object-directory-creation-appinfo-createappcontainertoken-redirect]]——AppInfo/`CreateAppContainerToken` 任意对象目录创建原语。
- 关联：[[code-analysis-reverse-windows-knowndlls-handle-hijack-ppl-unsigned-dll-injection]]——另一条 KnownDlls 注入 PPL 的路径（LdrpKnownDllDirectoryHandle 句柄劫持 + 任意零写）。
- 关联：[[code-analysis-reverse-windows-ppl-cached-signing-level-ntcreatesection-cve-2018-8449]]——在 PPL 内取得代码执行后继续提升签名级别。
- 变体：凡能被全局符号链接重定向的受保护对象路径（其他节对象目录等）同样适用；设备名换成 `GLOBALROOT\RPC Control\...` 可把永久符号链接建到 `\RPC Control` 下的任意名字。
- 边界：不能在 `\GLOBAL??` 下创建目录（无任意对象目录创建原语、或 AppInfo 已打补丁）时链断；目标用户 DOS 设备目录中无法种下 GLOBALROOT 链接、或目标服务不经 KnownDlls 加载时无效。

## 检测与防御

- 修复根因：AppInfo 使用 `CreateAppContainerTokenForUser` 在令牌创建期间模拟用户（2018 年 6 月补丁），消除任意对象目录创建原语。
- 检测：`\GLOBAL??` 下出现异常子目录（如 `\GLOBAL??\KnownDlls`）；用户 DOS 设备目录出现指向 `\GLOBAL??` 的 `GLOBALROOT` 符号链接；`DefineDosDevice` 传入非驱动器号设备名（含 `GLOBALROOT`、`\`、`RPC Control` 等）；`\KnownDlls` 中出现符号链接或非系统节对象；特权服务（Diagnostics Hub 等）加载不在系统 KnownDlls 节中的模块。
- 加固：保持 KnownDlls 的进程信任标签保护（限制为 PPL TCB 及以上）；审计对象管理器命名空间敏感路径的变更；限制普通用户对 `AppContainerNamedObjects` 内对象的重定向能力。
