---
id: code-analysis-reverse-windows-driver-pe-unload-assignment-reloc-checksum-patch
title: 手工修补 Windows 驱动 PE：把 7 字节空操作改回 DriverObject 字段赋值（mov [edi+34h], offset 卸载例程）+ 改写 .reloc 项 0x3192→0x3193 + 修正校验和
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: driver-pe-unload-assignment-reloc-checksum-patch
tags:
- reverse
- windows
- driver
- pe
- relocation
- checksum
- patch
- kernel
- ctf
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1536
  verified_at: '2026-12-22T14:48:38+08:00'
  notes: 已对照原文核对；修正 _DRIVER_OBJECT 字段偏移说明（x86 下 DriverUnload 为 0x34）；图片未下载，仅依据正文核对
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-driver-pe-unload-assignment-reloc-checksum-patch/
draft: false
kb_aliases:
- 驱动卸载例程赋值修复
- DriverObject 字段赋值 7 字节补丁
- C7 47 34 A4 10 01 00
- mov dword ptr [edi+34h] offset
- 驱动重定位表项改写
- 0x3192 改 0x3193
- IMAGE_REL_BASED_HIGHLOW 手工修改
- 驱动 PE 校验和修正
- LordPE checksum 自动修正
- 驱动无法加载 手工修复
---

## 一句话结论

当驱动在 DriverEntry 里对 DriverObject 字段的赋值指令被写成只把函数地址装进 EAX 又弹栈的空操作（`push eax; mov eax, offset sub_110A4; pop eax`，7 字节）时，卸载例程从未注册、驱动也无法按预期加载；把它在文件里改回 `mov dword ptr [edi+34h], offset sub_110A4`（机器码 `C7 47 34 A4 10 01 00`），把 .reloc 中对应旧立即数的项 `0x3192` 改成 `0x3193`（字节 `92 31`→`93 31`），再用 LordPE 自动重算 PE 校验和，驱动即可启动并在卸载时执行目标例程。

## 原理

- **同构指令模板**：DriverEntry 中已有 `mov dword ptr [edi+40h], offset sub_11006` 这条给 DriverObject 写函数指针的指令，机器码为 `C7 47 40 06 10 01 00`：`C7 /0` 是 `mov r/m32, imm32`，ModRM `47` 表示 `[edi+disp8]`，`40` 是字段偏移，随后 4 字节 `06 10 01 00` 是小端立即数 `0x00011006`。据此可推导同构补丁的机器码：`C7 47 <disp8> <imm32 小端>`。
- **空操作等于没赋值**：原文样本在 VA `0x11190` 的 7 字节是 `push eax; mov eax, offset sub_110A4; pop eax`（按指令推导字节为 `50 B8 A4 10 01 00 58`，其中立即数位于 `0x11192`，与原文重定位项指向的 RVA `0x1192` 吻合）——地址只进了 EAX 又被弹栈丢弃，DriverObject 没有任何字段被写入，卸载例程（`0x110A4`）因此从未注册，驱动"有点小问题"，卸载时也不会执行解密。把它覆盖为 `C7 47 34 A4 10 01 00` 即 `mov dword ptr [edi+34h], offset sub_110A4`。原文写的目标偏移是 `34h`，与 32 位 `_DRIVER_OBJECT` 中 `DriverUnload` 的字段偏移一致（x86 下 `DriverUnload` 位于 `0x34`，`DriverInit` 在 `0x2c`；x64 下偏移不同）；复现时应以 IDA 结构体视图和原指令实际偏移为准。
- **为什么必须补重定位**：立即数是按 ImageBase（原文 `0x10000`）生成的绝对 VA。驱动每次加载基址不同，若目标地址被占用而映像没有对应重定位项，指令会指向错误地址，驱动加载/启动失败。原 7 字节中 `mov eax, imm32` 的立即数位于 VA `0x11192`（RVA `0x1192`），本来就有重定位项；新指令的立即数位于 VA `0x11193`（RVA `0x1193`），所以把旧项改掉即可。
- **.reloc 编码**：重定位表由若干 `IMAGE_BASE_RELOCATION` 块组成，每块 = `VirtualAddress`(4) + `SizeOfBlock`(4) + 若干 WORD 项；项的高 4 位是类型（`3` = `IMAGE_REL_BASED_HIGHLOW`，x86 常用，表示修正 32 位地址），低 12 位是页内偏移；被修正地址的 RVA = 块 `VirtualAddress` + (项 & 0xFFF)。原文块的 `VirtualAddress = 0x1000`，RVA `0x1193` 对应项 = `0x3000 | 0x193 = 0x3193`，在文件里按小端写成 `93 31`；原 `0x3192` 项（对应旧立即数）已无用，直接替换，不需要新增项，也不用改 `SizeOfBlock`。
- **校验和**：改过代码与重定位后，可选头 `CheckSum`（OptionalHeader 偏移 `0x40`）失效，原文称不修就"不能启动"；用 LordPE 点 checksum 旁的 `?` 按钮自动重算并保存即可（等价于 `CheckSumMappedFile` / `MapFileAndCheckSum`）。
- **为什么成立**：字节级补丁保持文件布局不变，只把"没写回去的赋值"恢复成真正的 `mov [reg+disp], imm32`，并让加载器在基址变化时把该立即数一并修正，语义与正常编译出的赋值指令一致。

## 触发条件

- 目标为 Windows 驱动（.sys），在目标环境里加载/卸载行为不符合预期（如卸载例程未执行）。
- 有 IDA 等反汇编工具确认例程与字段偏移，有十六进制编辑器（010 Editor）与 PE 工具（LordPE）。
- 驱动内存在可对照的同构赋值指令，能推导出补丁机器码。
- 环境允许加载修改后的驱动（测试签名/关闭签名强制/调试环境，或改后重新签名）；有严格签名/完整性校验时需另行处理。

## 利用步骤

1. IDA 加载驱动，定位 DriverEntry 中写 DriverObject 字段的指令与目标卸载例程（原文 `sub_110A4`），确认 `0x11190` 处 7 字节是 `push eax; mov eax, offset sub_110A4; pop eax`。
2. 以 `mov dword ptr [edi+40h], offset sub_11006` 的机器码 `C7 47 40 06 10 01 00` 为模板，写出补丁 `C7 47 34 A4 10 01 00`（disp8=34h，imm32 小端）。
3. 010 Editor 搜索 `C7 47 40 06 10 01 00` 定位，把 VA `0x11190` 起 7 字节覆盖为补丁字节，另存为新的 .sys。
4. 用 LordPE 查看重定位表（原文条目对应 RVA `0x1185/0x118C/0x1192`，即项 `0x3185/0x318C/0x3192`），把 `0x3192` 改为 `0x3193`（字节 `92 31`→`93 31`）。
5. LordPE 点 checksum 旁的 `?` 自动修正 OptionalHeader.CheckSum，保存。
6. 重新加载驱动，确认能启动、卸载时走到 `0x110A4` 例程。

## PoC

原文无脚本化 PoC，全部用 010 Editor 与 LordPE 手工完成；关键字节如下（偏移仅对原文样本成立）：

```text
; 1) 指令补丁：VA 0x11190 起 7 字节
;    原: 50 B8 A4 10 01 00 58    push eax; mov eax, offset sub_110A4; pop eax
;    新: C7 47 34 A4 10 01 00    mov dword ptr [edi+34h], offset sub_110A4
;
; 2) 重定位项（.reloc 块 VirtualAddress=0x1000，类型 3）
;    RelocData = (3 << 12) | (RVA & 0xFFF) = 0x3000 | 0x193 = 0x3193
;    文件字节: 92 31  ->  93 31
;
; 3) LordPE: checksum 字段点 "?" 自动修正 -> Save
```

```python
# 按原文规则做一致性自检（非原文脚本）
def reloc_data(block_va, rva, typ=3):
    return (typ << 12) | (rva - block_va)

assert reloc_data(0x1000, 0x1193) == 0x3193
assert reloc_data(0x1000, 0x1192) == 0x3192
```

## 变体与关联

- 变体：若新指令立即数的位置不在旧重定位项上，需要在 .reloc 块中新增一项并相应增大 `SizeOfBlock`（原文先按此思路分析，后因可复用 `0x3192` 项而简化）；项数变化时保持块大小与对齐。
- 变体：补丁长度变化（如把短指令换成更长的指令）时，需挪动后续指令或用代码洞；本例是 7 字节原地替换。
- 变体：同一驱动里绕过设备打开例程的 PID 校验用 `75 xx`→`90 90` 的 NOP 补丁，见 [[code-analysis-reverse-windows-driver-create-pid-check-nop-key-init]]。
- 关联：[[code-analysis-reverse-windows-pe-import-reloc-parser]]（.reloc 块与项格式）、[[code-analysis-reverse-windows-pe-malformed-header-numberofrvaandysizes-sizeofrawdata-int2d]]（另一种"PE 被写坏后手工修好才能跑"）、[[code-analysis-reverse-windows-pe-add-tls-callback-manual-patch]]（手工改 PE 结构）。
- 边界：有数字签名/完整性校验的驱动改字节会失效；x64 驱动的指令编码、字段偏移与重定位类型不同；不要在生产环境加载改过的驱动。

## 检测与防御

- 完整性：驱动签名 + 哈希校验；开启驱动签名强制（Win10+ 默认），生产环境不允许未签名驱动。
- 检测：代码段/重定位表被改动而签名失效；加载前后比对驱动文件哈希；对可疑驱动用 IDA 检查 DriverEntry 中 `mov [reg+disp], imm32` 是否被替换成 `push/mov/pop` 之类的空操作。
- 分析侧：WinDbg 里用 `!drvobj <DriverObject> 2` 查看 DriverUnload 是否已注册；IDA 中用结构体视图核对 `_DRIVER_OBJECT` 字段偏移（x86 下 `DriverUnload` 为 `0x34`）。
