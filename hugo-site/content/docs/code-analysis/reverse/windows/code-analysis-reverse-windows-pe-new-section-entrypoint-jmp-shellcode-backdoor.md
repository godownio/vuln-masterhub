---
id: code-analysis-reverse-windows-pe-new-section-entrypoint-jmp-shellcode-backdoor
title: 手工新增 PE 区段并改写入口点 JMP：msfvenom shellcode 注入白程序后恢复原执行流
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: pe-new-section-entrypoint-jmp-shellcode-backdoor
tags:
- pe
- windows
- reverse
- binary-patch
- section
- entrypoint
- shellcode
- msfvenom
- lordpe
- ollydbg
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1235
  verified_at: '2026-12-14T08:48:10+08:00'
  notes: 已对照原文与15张图片核对；PESecurity ASLR=False、.demo 节 E00000E0 与补1000h个00、0040532C E9CFCC0000 jmp 00412000、messagebox 弹窗、popfd/popad 恢复序列与 jmp 回 00405331 均与原文一致
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-pe-new-section-entrypoint-jmp-shellcode-backdoor/
draft: false
kb_aliases:
- PE 新增区段注入
- LordPE 添加节
- 入口点 JMP 劫持
- 白程序 shellcode 后门
- EP 改写注入
---

## 一句话结论

用 LordPE 在 PE 节表末尾添加一个可读可写可执行的新节（如 `.demo`，VirtualSize/RawSize 各 +1000h），在文件尾补 1000h 个 `00` 让程序恢复可运行；再用 OllyDbg 把入口点改成 `JMP <新节起始地址>`，在新节中粘贴 msfvenom shellcode，末尾用 `popfd`/`popad` 恢复寄存器、复制原入口前几条指令后 `JMP` 回原入口，即可让合法程序启动时先执行 shellcode、之后功能不受影响。

## 原理

- **新增节**：PE 节表（Section Table）描述每个节的名称、VirtualSize、VirtualAddress、SizeOfRawData、PointerToRawData 与 Characteristics。用 LordPE 在节表末尾加一项 `.demo`，VirtualSize/RawSize 各加 1000h（4096 字节），Characteristics 置为可读可写可执行（如 `E00000E0`）。
- **文件必须补足节数据**：节表声明了 1000h 字节但文件没有对应数据时，加载器无法映射，程序报"无法运行"；用十六进制编辑器在文件尾补 1000h 个 `00` 后即可正常启动。
- **入口点劫持**：PE 可选头 `AddressOfEntryPoint` 指向程序第一条指令。把入口处指令改成 `JMP <新节虚拟地址>`（原文 `JMP 00412000`），执行流进入新节；shellcode 前的寄存器/栈状态需要先保存，执行完后再恢复，否则原程序崩溃。
- **恢复执行流**：shellcode 执行后 `popfd`/`popad` 恢复标志与通用寄存器，粘贴原入口的前几条指令（劫持时复制保存），最后 `JMP` 回原入口之后的地址；原文在 OllyDbg 中逐条验证恢复序列并保存文件，程序原有功能正常。
- **前提**：原文先用 PESecurity 检查目标 `ASLR=False`，绝对地址 `JMP 00412000` 才稳定；若开启 ASLR，需改用相对跳转或运行时定位。
- 该方法会让文件体积增大（新增节），但可放入任意大小的 shellcode，适合需要复杂载荷的场景。

## 触发条件

- 目标为合法 Windows PE 程序（白程序），攻击者可写入文件。
- 程序 ASLR 关闭（或用相对跳转/基址重定位处理）。
- 有 LordPE/OllyDbg 与十六进制编辑器；shellcode 可放入新增节。
- 攻击者能把修改后的程序投递给受害者运行（替换、捆绑、钓鱼等）。

## 利用步骤

1. `Get-PESecurity -file target.exe` 检查 ASLR/DEP 等；确认 ASLR=False。
2. LordPE 打开目标，在区段表末尾新增 `.demo`：VirtualSize/RawSize +1000h，Characteristics 设为可读可写可执行，保存。
3. 十六进制编辑器在文件尾追加 1000h 个 `00`，运行程序确认能正常启动。
4. OllyDbg 加载程序，在入口处把指令改为 `JMP <新节虚拟地址>`（原文 `JMP 00412000`），保存修改。
5. 生成 shellcode：`msfvenom -p windows/messagebox text="it's demo" -f hex`；在 OllyDbg 中进入新节，`右键 > 二进制 > 二进制粘贴` 粘贴 shellcode 并保存。
6. 执行验证 shellcode（原文弹出 messagebox）。
7. 恢复流程：shellcode 末尾改为 `nop`，加 `popfd`、`popad`，复制原入口前几条指令，最后 `JMP` 回原入口地址；保存后程序功能正常。

## PoC

```text
msfvenom -p windows/messagebox text="it's demo" -f hex

# 入口点（OllyDbg 修改）
0040532C   E9 CFCC0000   jmp 00412000     ; 跳入新增 .demo 节

# .demo 尾部恢复序列
...            call eax        ; shellcode 末尾
31C0           xor eax,eax
50             push eax
90             nop
9D             popfd
61             popad
55             push ebp
8BEC           mov ebp,esp
6A FF          push -1
E9 ...         jmp 00405331    ; 跳回原入口后续指令
```

## 变体与关联

- 不改变文件大小的两种做法：节尾空隙（slack space）注入，见 [[code-analysis-reverse-windows-pe-section-squeeze-entrypoint-shellcode-patch]]；代码空洞注入，见同篇代码空洞卡。
- 带签名白程序补丁：修改入口点会破坏签名，签名校验场景需改用证书表/签名后门手法（见 pentest/c2 下签名 EXE 补丁卡）。
- 边界：ASLR 开启、节表校验/完整性检查、打包壳或校验和检查会使本方法失效或需额外处理。

## 检测与防御

- **检测**：节表出现新增的 RWX 节、入口点 RVA 不在 `.text` 等常规节内、文件大小与官方版本不一致；PE 头/节表异常熵值与 shellcode 特征；程序启动即弹窗/外联。
- **防御**：校验数字签名与文件哈希；对可执行文件做白名单/完整性监控；开启 ASLR/DEP/CFG；EDR 监控进程的 RWX 内存与入口点异常执行。
