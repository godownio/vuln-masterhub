---
id: binary-pwn-stack-mscomctl-loadmfcpropertyset-multibytestr-overflow
title: MS12-027 未编号漏洞：MSCOMCTL.OCX LoadMFCPropertySet 对 MultiByteStr 属性 0x148 栈缓冲越界复制
type: scenario
domain: binary
path: binary/pwn/stack
technique: mscomctl-loadmfcpropertyset-multibytestr-overflow
tags:
- pwn
- stack-overflow
- windows
- office
- mscomctl
- mfc-property-set
- ret2shellcode
- document-exploit
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
affected_versions: MSCOMCTL.OCX 6.01.9545（Office 2007 Professional，MS12-027 修补）
verification:
  verified_by: verifier-V921
  verified_at: '2026-11-17T19:40:20+08:00'
  notes: 已对照原文与图24/25/27/28/31/33/36/37/38/40核对：LoadMFCPropertySet sub esp,148h、0x27602E9A rep movsd/rep movsb、EDI=0x00304F90 栈缓冲、0x27583E30 jmp esp 前 ROP pop 链、ntdll + kernel32 API hash 解析、cmp eax,0x2000 与标记 0x75696F70/0x8E576F3D、virus.doc D0CF11E0 OLE 头、temp.tmp MZ、cmd.exe /c start WINWORD.EXE /q、GetCurrentProcess+TerminateProcess 均与图一致；原文明确两漏洞均在 MSCOMCTL.OCX 6.01.9545 存在并由 MS12-027 修补，affected_versions 保留；无独立 PoC（仅样本逆向）故 confidence medium 合理；与 CVE-2012-0158 卡触发函数不同、非同链
url: /docs/binary/pwn/stack/binary-pwn-stack-mscomctl-loadmfcpropertyset-multibytestr-overflow/
draft: false
kb_aliases:
- MSCOMCTL.OCX 第二处栈溢出
- LoadMFCPropertySet 溢出
- MultiByteStr 属性溢出
- MS12-027 无 CVE 漏洞
- Office 文档栈溢出样本
---

## 一句话结论

MS12-027 除 CVE-2012-0158 外还修补了 MSCOMCTL.OCX 中一处未分配 CVE 编号的栈溢出：`LoadMFCPropertySet` 为 `MultiByteStr` 类型属性在栈上固定分配 0x148 字节后，按输入属性长度用 `rep movsd/rep movsb` 复制数据且不校验边界，恶意文档在解析 MFC property set 时即可溢出栈并劫持执行流；在野样本以 ROP + `jmp esp` 转入栈上 shellcode，解密释放 PE 与诱饵文档后执行。

## 原理

- **攻击面**：Office 文档中的控件状态以 MFC property set 形式持久化；解析属性时 MSCOMCTL.OCX 的 `LoadMFCPropertySet` 按属性类型分派处理，`MultiByteStr` 属性会先取长度、再复制字符串内容。
- **溢出点**：函数序言 `sub esp, 148h` 为 `MultiByteStr` 分配 0x148 字节栈空间；复制循环位于 `0x27602E9A`（`rep movsd dword ptr es:[edi], dword ptr [esi]` 后接 `rep movsb`），源为文档数据、目标 `edi = 0x00304F90` 指向栈缓冲。长度完全来自输入，超过 0x148 即覆盖栈上相邻变量与返回地址。
- **为什么可利用**：MSCOMCTL.OCX 6.01.9545 未启用 ASLR，`jmp esp` 等跳板地址固定；样本先用 ROP 链处理 DEP/寄存器，再经 `jmp esp`（示例 `0x27583E30`）跳到已复制到栈上的 shellcode。
- **样本 shellcode 行为**：入口先做 `inc/dec` 混淆解码（含 `DADADADA` 比较标记），通过 TEB→PEB→`FS:[0x30]` 获取 kernel32 基址，按函数名 hash 解析 API（含 `LoadLibrary("ntdll")`）；然后判断自身文件大小（>0x2000 则移动文件指针），读取文件数据并按标记（`0x75696F70`、`0x8E576F3D`）定位内嵌载荷，从堆分配内存解密出 PE，释放 `virus.doc`（OLE 头 `D0 CF 11 E0`）与隐藏的 `temp.tmp`（PE，`MZ` 头），执行 `cmd.exe /c start WINWORD.EXE /q "<tmp>\virus.doc"` 与 `temp.tmp`，最后 `GetCurrentProcess` + `TerminateProcess` 退出。
- **与 CVE-2012-0158 的区别**：触发函数不同（`LoadMFCPropertySet` vs `CObj::Load`），本漏洞没有分配 CVE 编号，仅在同一 MS12-027 公告中修复；利用技术同为“文档解析进入 + 栈溢出 + ret2shellcode”。

## 触发条件

- 未打 MS12-027 补丁的 Office（原文环境：Windows 7 SP1 x86 + Office 2007 Professional，MSCOMCTL.OCX 6.01.9545）。
- 受害者打开构造的文档，文档中的控件属性数据被 `LoadMFCPropertySet` 解析。
- `MultiByteStr` 属性长度超过 0x148 栈缓冲并可覆盖到返回地址；该版本模块未启用 ASLR，跳板地址可固定。
- 样本经 ROP + `jmp esp` 利用，说明存在 DEP 时同样可绕过。

## 利用步骤

1. 准备能持久化控件属性的 Office 文档（ListView 等 ActiveX 控件对象的 property set），或直接分析在野样本的文档结构，定位属性长度字段。
2. 用调试器附加 Office 进程打开文档，在 MSCOMCTL.OCX 的 `LoadMFCPropertySet` 下断；观察序言 `sub esp,148h` 后的 `rep movsd/rep movsb` 复制（示例触发点 `0x27602E9A`），确认复制长度来自文件、目标为栈缓冲 `edi=0x00304F90`。
3. 将属性长度增大到覆盖返回地址，按样本方式布置 ROP 链与 `jmp esp`（示例 `0x27583E30`），在返回地址后的栈上放置 shellcode。
4. shellcode 先用解码器解出主体（`inc/dec` 混淆 + `DADADADA` 标记），再通过 TEB 动态解析 kernel32 API，避免硬编码版本地址。
5. 载荷阶段读取文档自身数据、按标记定位并解密内嵌 PE/诱饵文档，落盘 `%TEMP%` 后执行；最后终止宿主进程降低被察觉概率。

## PoC

```text
无独立可复现 PoC：原文基于两例在野恶意 .doc 样本做逆向分析
（触发点 0x27602E9A、复制目标栈缓冲 0x148、jmp esp 0x27583E30 均来自样本调试）。
构造要点：MultiByteStr 属性长度 > 0x148 → 覆盖返回地址 → ROP + jmp esp → 栈上 shellcode。
```

```text
溢出复制形态（示例版本）：
27602D17  mov ebp, esp
27602D1A  sub esp, 148h          ; 固定 0x148 栈缓冲
...
27602E87  mov eax, [esi-4]       ; 属性长度（来自文档）
27602E8A  lea edi, [esp-148h]    ; 目标栈缓冲
27602E8E  mov ecx, eax
27602E90  shr ecx, 2
27602E93  rep movsd              ; 越界复制
27602E95  ... rep movsb
27602E9A  ...
```

## 变体与关联

- 关联：[[binary-pwn-stack-cve-2012-0158-mscomctl-cobj-load-listview-overflow]]——同一组件、同一 MS12-027 补丁内的另一处溢出，`CObj::Load` 通过“长度覆盖 + 二次读取”溢出，本卡通过 `MultiByteStr` 属性长度直接溢出；两卡可对照审计 MFC property set 与 Cobj 两条解析路径。
- 变体：其他 `MultiByteStr`/`WideStr` 等变长属性类型、以及复用同类 MFC property set 解析逻辑的 ActiveX 控件都可能存在同构问题；审计时关注“固定栈缓冲 + 输入长度”组合。
- 变体：样本的 `inc/dec` 混淆解码、API 名 hash 解析、按文件大小与标记定位内嵌数据、双载荷（PE+诱饵文档）是 Office 木马常见 loader 结构，可迁移到其他文档漏洞载荷分析。
- 边界：打过 MS12-027 的机器不受影响；文档控件被禁用/沙箱剥离时无法触发；本卡未给出从零构造 POC，复现需以样本或自行构造属性数据为基础（confidence: medium）。

## 检测与防御

- 检测：监控 Office 进程在解析文档时 MSCOMCTL.OCX 内 `rep movsd` 大长度复制的异常；扫描 doc/ppt/xls 内嵌控件 property set 的异常长度；关注 Office 子进程执行 `cmd.exe /c start WINWORD.EXE`、向 `%TEMP%` 写入 PE/隐藏 tmp 文件并执行、以及进程自我终止的行为组合。
- 修复：安装 MS12-027 补丁（KB2680601/KB2680602），升级 Office 与 MSCOMCTL.OCX。
- 加固：禁用 ActiveX 控件与不可信文档的嵌入对象；启用 DEP/ASLR 与 Office ASR 规则；邮件网关与沙箱对文档做动态分析。
- 防御：对 MFC property set 等变长属性解析实施严格长度校验与安全复制（`strncpy_s`/边界检查），不要把固定栈缓冲与输入长度直接组合。
