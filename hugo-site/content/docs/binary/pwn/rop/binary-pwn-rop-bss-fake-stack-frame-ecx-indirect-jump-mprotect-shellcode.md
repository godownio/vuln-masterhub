---
id: binary-pwn-rop-bss-fake-stack-frame-ecx-indirect-jump-mprotect-shellcode
title: i386 静态程序借「弹栈到 ecx + 跳 [ecx-4]」gadget 把栈迁移到 BSS 假栈帧，ret2mprotect(bss,0x1000,7) 后执行 shellcode
type: scenario
domain: binary
path: binary/pwn/rop
technique: bss-fake-stack-frame-ecx-indirect-jump-mprotect-shellcode
tags:
- pwn
- rop
- i386
- stack-pivot
- fake-stack-frame
- mprotect
- shellcode
- indirect-jump
- static-link
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1024
  verified_at: '2026-12-10T04:10:27+08:00'
  notes: 已对照原文 overflow 节核对：原文明确汇编为跳转 ecx-4 指向地址、前面弹栈到 ecx 可完成栈迁移；exp name=0x080EF320+4、pl=p32(mprotect,0x8070A70)+p32(0x080EF334)+p32(bss,0x080EF000)+p32(0x1000)+p32(7)+shellcode、第二次 0xc8+p32(0x080EF324)。卡内假帧布局与 mprotect 取参推导（[esp]=0x080EF334 返回地址、[esp+4..12]=bss/0x1000/7）与 exp 完全吻合；gadget 精确语义因反汇编图缺失已标 medium 并注明需按目标确认，合理。链接卡均存在。未本机复跑。
url: /docs/binary/pwn/rop/binary-pwn-rop-bss-fake-stack-frame-ecx-indirect-jump-mprotect-shellcode/
draft: false
kb_aliases:
- ecx-4 间接跳转
- BSS 假栈帧
- 栈迁移 mprotect
- i386 ret2mprotect shellcode
- pop ecx 帧指针
---

## 一句话结论

i386 静态链接程序的溢出函数尾部不是常规 ret，而是「把栈上值弹出到 ecx、再 jmp [ecx-4]」。若溢出把该值设为 BSS 中假栈帧的第二槽（本例 0x080EF324），gadget 以 ecx 完成栈迁移并跳到 [ecx-4]（假帧第一槽 = mprotect）；mprotect 从假帧取参 (bss, 0x1000, 7) 把 BSS 改为 RWX，其返回地址指向假帧尾部已写入的 shellcode，一次溢出同时完成 NX 绕过和 getshell。

## 原理

- **非常规返回路径**：原文汇编显示溢出函数结尾会「把栈内容弹到 ecx，然后跳转到 [ecx-4] 指向的地址」——即控制流下一跳来自受控内存、帧指针来自受控栈值的间接跳转 gadget。
- **BSS 假栈帧**：在全局 name 缓冲区（本例 0x080EF320 起）布置 `[mprotect, 0x080EF334, bss, 0x1000, 7, shellcode]`，溢出返回槽填 0x080EF324（假帧第二槽地址）。
- **触发过程**：返回时 ecx=0x080EF324，[ecx-4]=0x080EF320 处是 mprotect；栈指针迁移到 0x080EF324 后，mprotect 看到的栈布局为 [esp]=0x080EF334（返回地址）、[esp+4]=0x080EF000（bss）、[esp+8]=0x1000、[esp+12]=7，于是内核调用 mprotect(0x080EF000, 0x1000, 7)。
- **收尾**：mprotect 返回后 ret 到 0x080EF334 处的 shellcode 执行；此时 BSS 页已 RWX，NX 被绕过。
- **为什么成立**：静态链接且无 PIE，mprotect 与 BSS 地址固定；程序同时提供了「帧指针取自栈上受控值」和「下一跳取自受控内存」的 gadget，等价于一次 setcontext 式寄存器和栈迁移，不需要 pop rdi/rsi/rdx 链。
- **说明**：原文对此只有一句汇编描述且随文反汇编图未提供；本卡按 exp 布局还原 gadget 语义，换目标时必须在调试器中确认函数尾部的真实指令序列。

## 触发条件

- i386 静态链接、无 PIE（mprotect/BSS 地址固定）、NX 开启（需要 mprotect）。
- 存在栈溢出可覆盖返回槽；函数尾部存在把栈上值装入 ecx 并 jmp [ecx-4]（或等价语义）的间接跳转 gadget。
- BSS 中有可写的全局缓冲区（name），可放入假栈帧，且其地址能作为溢出槽值。
- 程序内有 mprotect 或等价可调用的系统调用包装。

## 利用步骤

1. 反汇编溢出函数，确认尾部「pop ecx; jmp [ecx-4]」式序列（或调试器单步确认帧迁移行为）。
2. 定位 name 缓冲区（本例 0x080EF320）、mprotect 地址（0x08070A70）与假帧尾部 shellcode 地址（0x080EF334）。
3. 第一次输入把假栈帧写进 name：`p32(mprotect) + p32(shellcode) + p32(bss) + p32(0x1000) + p32(7) + sc`。
4. 第二次输入溢出（本例 0xc8 填充 + `p32(0x080EF324)`）覆盖返回槽，触发迁移。
5. mprotect 修改 BSS 权限后返回 shellcode，getshell。

## PoC

```python
# i386 静态链接；地址来自原文题目，未在本机执行
name = 0x080EF320
bss = 0x080EF000
mprotect = 0x8070A70
sc = asm(shellcraft.sh())
pl = p32(mprotect) + p32(0x080EF334) + p32(bss) + p32(0x1000) + p32(7) + sc
sa("could you tell me your name?\n", pl)                          # 假栈帧写入 BSS
sa("i heard you love gets,right?\n", b'a'*0xc8 + p32(name + 4))   # 溢出触发栈迁移
io.interactive()
```

说明：假帧布局按「mprotect 从 [esp] 取返回地址、[esp+4..] 取三个参数」的跳转调用约定推导，gadget 精确语义需按目标确认。

## 变体与关联

- ret2reg（call eax 执行栈上 shellcode）见 [[binary-pwn-stack-ret2reg-call-eax-stack-shellcode]]；本卡是「间接内存跳转 + 假栈帧」的迁移变体。
- ROP 调 mprotect 的常规做法见 [[binary-pwn-rop-mprotect-bss-rwx-read-shellcode]]；本卡不依赖 ROP gadget 链，而用一次假帧调用。
- 其它栈迁移组合：[[binary-pwn-stack-pivot-leave-ret-bss]]、[[binary-pwn-rop-mov-rsp-rdi-jmp-r13-system]]（寄存器当帧指针 + 间接跳转）。
- 边界：gadget 语义不符（例如只是 `pop ecx; ret`）时退化为普通 ret，需要改用 ROP；BSS 不可写或 mprotect 地址不可知（PIE）时失效。

## 检测与防御

- **编译/加固**：开启 PIE 使 mprotect/BSS 不可预测；NX + W^X；CET/shadow stack 限制 ret 与间接跳转劫持。
- **检测**：进程对 BSS 调用 mprotect(PROT_EXEC)、随后从 BSS 执行代码；vmmap 中 BSS 页变为 rwxp；全局缓冲区出现「函数地址 + 参数 + shellcode」布局。
- **防御**：PaX/W^X 或 seccomp 过滤 mprotect 的 PROT_EXEC；不要在 BSS 保留可写且可被当作帧的区域。
