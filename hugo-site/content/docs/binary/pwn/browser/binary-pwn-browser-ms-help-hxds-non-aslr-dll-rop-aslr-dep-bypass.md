---
id: binary-pwn-browser-ms-help-hxds-non-aslr-dll-rop-aslr-dep-bypass
title: ms-help 协议加载未启用 ASLR 的 hxds.dll：借固定地址 gadget 为 IE 漏洞利用提供 ASLR 绕过与 ROP 栈迁移
type: scenario
domain: binary
path: binary/pwn/browser
technique: ms-help-hxds-non-aslr-dll-rop-aslr-bypass
tags:
- windows
- ie
- browser
- aslr-bypass
- dep-bypass
- rop
- stack-pivot
- ms-help
- hxds
- office
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V920
  verified_at: '2026-11-17T19:30:04+08:00'
  notes: 已对照 8951 原文与图片核对：ms-help 协议加载 C:\Program Files\Common Files\microsoft shared\Help\hxds.dll、该文件未开启 ASLR、stackpivot 0x51be4a41/0x51bd29c7 均为原文明确表述；与本篇 CVE-2012-4792 完整利用(img27 弹计算器)构成实战链路，属可复用 ASLR/DEP 绕过技巧卡，非未打通半链。未验证点：模块基址位于 0x51bd0000 一带与 ROP 链调 VirtualProtect 系由 gadget 地址/常规链推断，原文未明说；未复现。
url: /docs/binary/pwn/browser/binary-pwn-browser-ms-help-hxds-non-aslr-dll-rop-aslr-dep-bypass/
draft: false
kb_aliases:
- ms-help ASLR bypass
- hxds.dll ROP
- 非 ASLR 模块绕过
- Office Help ASLR 绕过
- IE 无泄露绕过 ASLR
---

## 一句话结论

在安装了 Office 的 Windows 上，IE 页面执行 `location.href='ms-help:'` 会加载 `C:\Program Files\Common Files\microsoft shared\Help\hxds.dll`，该模块未启用 ASLR、加载基址固定；攻击者可直接用其中的 stack pivot 与 ROP gadget 组成利用链，在无需任何内存泄露的情况下同时绕过 ASLR 与 DEP，把 IE 内存破坏漏洞升级为代码执行。

## 原理

- **协议触发加载**：`ms-help:` 是 Office 注册的协议处理器，IE 导航到该协议时会加载 Help 相关组件，其中包括 `hxds.dll`。该加载发生在页面脚本可控的时机，可在触发内存破坏之前完成。
- **未启用 ASLR**：`hxds.dll` 编译时没有启用 ASLR（无 /DYNAMICBASE），进程内的加载基址不是随机的。攻击者可以离线在目标版本的 `hxds.dll` 上搜索 gadget，并把地址硬编码进利用代码。
- **缺口利用方式**：典型的内存破坏点（如 UAF 后的 `call dword ptr [eax+0xDC]`、对象虚调用）先让执行流落到可控数据/伪造对象，再由 `hxds.dll` 固定地址上的 stack pivot gadget 把栈切换到堆喷射区；后续 ROP 链全部由固定地址 gadget 组成，调用 `VirtualProtect` 把 shellcode 所在页改为可执行并跳入。DEP 由 ROP 本身绕过，ASLR 则依靠非随机模块绕过，全程不需要泄露。
- **版本相关性**：该 DLL 随 Office 版本不同而不同（文件、基址、gadget 都不同），利用时必须按目标 Office 版本/位数重新确认。实测（Office 2010 x86）中可用两处 stack pivot：0x51be4a41 与 0x51bd29c7，模块基址位于 0x51bd0000 一带。

## 触发条件

- 目标机安装了 Office 且包含 Help 组件，`hxds.dll` 存在于上述路径；`ms-help:` 协议已注册、IE 允许导航到它。
- 攻击者已经通过其他漏洞取得间接调用/EIP 控制——本技巧是 ASLR/DEP 绕过原语，本身不是漏洞。
- 需按目标 Office 版本准备 gadget 地址；新版本 Office 或已清理该组件的系统上不可用，需换其他非 ASLR 模块或信息泄露方案。

## 利用步骤

1. 在与目标同版本/同位数 Office 的 `hxds.dll` 上离线定位 stack pivot（如 xchg/leave/mov esp 类 gadget，实测 0x51be4a41、0x51bd29c7）以及 `VirtualProtect` 调用所需寄存器 gadget。
2. 在恶意页面中尽早执行导航，让 `hxds.dll` 在触发内存破坏前完成映射：

```html
<SCRIPT language="JavaScript">
   location.href = 'ms-help:'
</SCRIPT>
```

3. 布置内存破坏点：令悬垂对象/伪造结构中的函数指针指向喷射区入口或直接指向 pivot gadget，使第一次间接调用就进入 `hxds.dll` 的 gadget。
4. pivot 后由 `hxds.dll` gadget 组成 ROP：设置参数调用 `VirtualProtect(shellcode, len, PAGE_EXECUTE_READWRITE, &old)`，再跳转 shellcode。
5. shellcode 在 IE 进程上下文执行（该链在完整 IE 利用中实测弹出计算器）。

## PoC

加载与可用 pivot 要点（不依赖具体漏洞触发代码）：

```html
<SCRIPT language="JavaScript">
   location.href = 'ms-help:'
</SCRIPT>
```

加载后 `hxds.dll` 位于固定基址；Office 2010 x86 构建中 stack pivot 可用 0x51be4a41 与 0x51bd29c7。完整 ROP 链依赖具体模块构建，必须按目标版本重新搜索 gadget 与确认基址，本卡不复现整条链。

## 变体与关联

- **Office 版本变体**：不同 Office 版本/位数下 `hxds.dll` 的基址与 gadget 全部不同，同一技巧需重新适配；Office 未安装则该路径不可用。
- **同类非 ASLR 模块**：任何会被 IE/Office 加载、未启用 ASLR 的旧模块（旧输入法、旧 ActiveX、旧帮助组件）都可作为固定 gadget 来源，思路相同。
- **实战链路**：[[binary-pwn-browser-ie-cve-2012-4792-cbutton-uaf-default-element-heap-placeholder-rop]] 的完整利用即用本技巧完成 ASLR/DEP 绕过。
- **Windows ROP 基础**：[[binary-pwn-stack-win-dep-ret2libc-virtualprotect-bypass]]、[[binary-pwn-stack-win32-ret2dll-iat-msvcrt-system-cmd]]。

## 检测与防御

- **缓解**：启用 EMET 或系统 Force ASLR（强制重定位未启用 ASLR 的旧模块）；不需要 Office Help 时删除或重命名 `hxds.dll`；注销 `ms-help` 协议处理器（HKEY_CLASSES_ROOT\ms-help 与 HKCU\Software\Classes\ms-help）。
- **检测**：iexplore.exe 收到页面导航到 `ms-help:`；IE 进程随后加载 `hxds.dll`；出现指向 `hxds.dll` 地址区间的 ROP gadget 命中、`VirtualProtect` 改可执行权限与堆/栈上 shellcode 执行。
- **新系统**：新版 Office/Windows 大多已更新或移除旧 Help 组件，该技巧主要威胁仍使用老 Office 的环境。
