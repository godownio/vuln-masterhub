---
id: binary-pwn-rop-coop-vfgadget-atl-createcontrolwindow-rwx-thunk
title: COOP vfgadget 取 RWX 页：ATL::CComControl::CreateControlWindow 经 _stdcallthunk 的 VirtualAlloc(PAGE_EXECUTE_READWRITE) 分配 thunk
type: scenario
domain: binary
path: binary/pwn/rop
technique: coop-vfgadget-atl-createcontrolwindow-rwx-thunk
tags:
- pwn
- rop
- coop
- vfgadget
- cfi
- atl
- createcontrolwindow
- stdcallthunk
- virtualalloc
- rwx
- windows
- shellcode
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1392
  verified_at: '2026-12-19T18:50:24+08:00'
  notes: 已对照原文与截图核对：ATL::CComControl::CreateControlWindow 位于 Windows 7 SP1 shell32.dll 6.1.7601.23403，thunk 数据 c7 44 24 04 [this] e9 [WndProc]（mov [esp+4],thisPointer; jmp WndProc），ATL::_stdcallthunk::Init 内 push 40h/mov eax,1000h/push eax/push eax/push 0/call ds:__imp_VirtualAlloc@16 与 img/01.png 截图逐行一致；对象 +0x5c 存 thunk 指针、唯一 NULL 检查可控、需 ML-ARG-G 转发 2 参数以匹配 3 参 Magic 均与原文一致。dedup 复跑仅命中自身（trigram 1.0），与 COOP 主卡为拆分关系并已互链；无来源 URL/文章 ID/比赛名泄漏。
url: /docs/binary/pwn/rop/binary-pwn-rop-coop-vfgadget-atl-createcontrolwindow-rwx-thunk/
draft: false
kb_aliases:
- ATL CreateControlWindow vfgadget
- CComControl::CreateControlWindow
- ATL thunk VirtualAlloc RWX
- _stdcallthunk Init
- COOP 取 RWX 页
- vfgadget RWX
- WndProc thunk
---

## 一句话结论

在 COOP（绕过 CFI）链中可把 Windows 7 SP1 的 shell32.dll（6.1.7601.23403）中的合法虚函数 `ATL::CComControl::CreateControlWindow` 当 vfgadget：它在创建窗口时经 `ATL::_stdcallthunk::Init` 调用 `VirtualAlloc(0, 0x1000, MEM_COMMIT, 0x40=PAGE_EXECUTE_READWRITE)` 为 WndProc thunk 分配可写可执行页并把 thunk 指针存到对象 +0x5c；调用前只需一个可控成员为 NULL 过检查，于是不需要 ROP/栈迁移就拿到 RWX 页写 shellcode，在满足 CFI 约束的前提下取得代码执行。

## 原理

- **vfgadget 是什么**：CFI 场景下不能跳到自定义代码，但可以借 vtable 在某偏移处的**合法虚函数**做有副作用的操作；本卡的副作用是“分配可执行页并留下指针”。
- **`ATL::CComControl::CreateControlWindow`**：ATL（活动模板库）用于简化 Windows COM 对象编程，CComControl 是提供创建/管理 ATL 控件方法的类，出现在 shell32.dll（版本 6.1.7601.23403）等 Windows 库中。按文档该方法通过 `CWindowImpl::Create` 初始化并创建窗口对象；每个窗口都要有一个 WndProc 回调。
- **ATL thunk（WndProc 回调转虚调用）**：该函数把 thunk 当作窗口 WndProc 过程。thunk 用 C++ this 指针覆盖第一个 WndProc 栈参数（本应是窗口 HANDLE），把 Windows C 回调转成虚函数调用：
  - 数据：`c7 44 24 04 [DWORD thisPointer] e9 [DWORD WndProc]`
  - 反汇编：`mov dword ptr [esp+0x4], thisPointer` ; `jmp WndProc`
- **thunk 页是 RWX**：thunk 由 `ATL::_stdcallthunk::Init` 写入 `VirtualAlloc` 分配的内存页，flProtect 参数为 0x40（EXECUTE_READWRITE）：
  - `push 40h`（flProtect = PAGE_EXECUTE_READWRITE）；`mov eax,1000h`；`push eax`（flAllocationType = MEM_COMMIT）；`push eax`（dwSize = 0x1000）；`push 0`（lpAddress = NULL）；`call ds:__imp_VirtualAlloc@16`。
  - 于是该 vfgadget 直接在 CFI 环境下送上一块 RWX 内存，用作 shellcode 落点。
- **指针落点**：创建的 thunk 指针随后保存在伪造 CComControl 对象的 `+0x5c` 偏移处；COOP 流程返回后 `read(magic_object+0x5c)` 即可拿到，`& 0xFFFFF000` 页对齐得页基址。
- **唯一检查可控**：能阻止调用 `_stdcallthunk::Init` 的只有一个检查——验证对象的某个成员为 NULL；对象是攻击者伪造的，完全可控。
- **参数个数约束与桥接**：原例 magic 方法向虚函数传 3 个参数，而 `CreateControlWindow` 只接收 2 个参数，直接调用会栈不平衡崩进程；因此要把 `CreateControlWindow` 的 vtable 槽（+0x4c）挂在会转发 2 参数的 ML-ARG-G（`CLibrariesFolderBase::v_AreAllLibraries`，接收 3 参数并向被调者传 2 参数）之下，由主循环 gadget 间接调用。
- **为什么满足 CFI**：目标始终是 shell32.dll 的合法虚函数（CFG 通过）；没有改返回地址/栈（Shadow Stack 通过）；`VirtualAlloc` 由合法函数内部合法偏移调用（对只盯关键函数调用的 EMET 类防护也成立）。
- **版本性**：该 thunk 行为与 Windows 7 Build 7601 SP1 / 该 shell32.dll 版本相关，后续 ATL 版本可能已更改（旧 ATL 组件与新版本存在冲突的公开 KB 说明）；换系统/打补丁后 gadget 可能失效，需重找。

## 触发条件

- 目标进程加载了含旧版 ATL 的系统模块（原例 Windows 7 SP1 shell32.dll 6.1.7601.23403），且已有 CFI 保护（CFG/Shadow Stack）下的执行需求。
- 攻击者具备任意读写原语并能伪造对象/vtable、触发虚调用（COOP 场景，如 Flash CVE-2015-5122 UAF 得到的 read/write）。
- 需要一块可写可执行内存放 shellcode（DEP 开启、无法 ROP 调 mprotect/VirtualProtect 时）。
- 调用点参数个数能用 ML-ARG-G 对齐（否则栈不平衡崩溃）。
- 伪造对象中触发 `_stdcallthunk::Init` 检查的那个成员置为 NULL。

## 利用步骤

1. 以 vfgadget 条件在 shell32.dll 中筛选：从 vtable 交叉引用的虚函数、含寄存器间接调用、参数个数匹配（retn X）、向被调者转发参数、长度 <0x30 字节，找到 `CComControl::CreateControlWindow`。
2. 伪造 CComControl 对象：所需成员多为 0（保持唯一 NULL 检查通过），准备好被调用参数。
3. 通过 COOP 伪 vtable 把 `[vtable+0x4c]` 指到 `CreateControlWindow`，由 ML-ARG-G 转发 2 参数间接调用它；其内部 `ATL::_stdcallthunk::Init` 调 `VirtualAlloc(0, 0x1000, 0x1000, 0x40)` 得到 RWX 页并写入 thunk。
4. 调用返回后用读原语读对象 `+0x5c` 的 thunk 指针，`& 0xFFFFF000` 页对齐拿 RWX 页基址。
5. 把 shellcode 写入该页；把魔术 vtable 槽位指向 shellcode（或直接调用），再次触发虚调用执行 shellcode。

## PoC

```text
; ATL thunk（作为 WndProc）数据与反汇编
c7 44 24 04 [DWORD thisPointer] e9 [DWORD WndProc]
mov dword ptr [esp+0x4], thisPointer
jmp WndProc
```

```text
; ATL::_stdcallthunk::Init 内的 VirtualAlloc（截自 IDA）
push 40h                ; flProtect = PAGE_EXECUTE_READWRITE
mov  eax, 1000h
push eax                ; flAllocationType = MEM_COMMIT (0x1000)
push eax                ; dwSize = 0x1000
push 0                  ; lpAddress = NULL
call ds:__imp_VirtualAlloc@16 ; VirtualAlloc(x,x,x,x)
```

```actionscript
// 挂到主循环 gadget 之后调用；返回后读取 RWX 页指针并页对齐
eba.write(magic_vtable + 0x4c, createWindow_g);   // ATL::CComControl::CreateControlWindow
// ... 触发 COOP 流（见 COOP 主卡）...
var allocated_address:uint = eba.read(magic_object + 0x5c);  // thunk 指针存在对象 +0x5c
allocated_address = allocated_address & 0xFFFFF000;          // 页基址，写入 shellcode
```

## 变体与关联

- COOP 原理、假 vtable、ML-ARG-G 主循环与完整链见 [[binary-pwn-rop-coop-cfi-bypass-fake-vtable-mainloop-gadget]]；本卡只拆出 CreateControlWindow 这个拿 RWX 页的 vfgadget。
- 原文还列出 Flash DLL 18.0.0.203 中的 5 个 vfgadget（建子目录、写 `digest.s`、`MoveFileEx` 改名 `atl.dll`、`SetCurrentDirectory`、`LoadLibrary atl.dll`），原文仅将其列为后续研究方向，未给出完整 PoC 或端到端演示，仅作参考。
- 同类“合法调用点触发 RWX/mprotect”思路可对照各平台 ROP 卡中的 `mprotect`/`VirtualProtect` 链（本卡特征是不改栈、不 ROP，全靠合法虚函数副作用）。

## 检测与防御

- **监控 RWX**：对 `VirtualAlloc` 带 `PAGE_EXECUTE_READWRITE (0x40)` 的调用（尤其调用栈来自 ATL `_stdcallthunk::Init` 而实际对象/参数异常）告警；强制 DEP，禁止 RWX 页。
- **细粒度 CFI / vtable 完整性**：校验虚调用点与对象类型匹配、vptr 必须指向模块只读 vtable 段；伪造对象（vptr 指向堆/spray）即被拦。
- **修补原语**：修复 UAF 等内存破坏（如 Flash 升级到 >18.0.0.203）；攻击者没有任意写就无法伪造对象与 vtable。
- **升级 ATL**：新 ATL thunk 实现/分配方式变化（旧 ATL 组件兼容性公告），可使文中针对该 shell32.dll 版本的 gadget 失效——属缓解，不是根治。
- **检测**：对象 +0x5c 附近出现指向新分配 RWX 页的指针；同一进程里出现“虚表 +0x18 指向循环型虚函数、+0x4c 指向窗口创建函数”的异常组合；thunk 页被写入 shellcode 特征字节。
