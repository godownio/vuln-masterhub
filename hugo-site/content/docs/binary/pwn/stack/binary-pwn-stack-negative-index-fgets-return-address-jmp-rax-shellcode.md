---
id: binary-pwn-stack-negative-index-fgets-return-address-jmp-rax-shellcode
title: 菜单下标可为负：fgets 写入点前移覆盖自身返回地址，jmp rax 跳入写入区执行 shellcode
type: scenario
domain: binary
path: binary/pwn/stack
technique: negative-index-fgets-self-return-overwrite-jmp-rax-shellcode
tags:
- pwn
- stack
- oob-write
- negative-index
- fgets
- ret2shellcode
- jmp-rax
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1046
  verified_at: '2026-12-10T16:44:16+08:00'
  notes: 已对照原文handoff节核对：int接收下标仅上界比较可传负数、fgets写入目标随负下标前移、原文pwndbg显示RDI=0x7fffffffd870与RSP=0x7fffffffd898相差0x28即返回地址槽、fgets返回rax指向缓冲区、jmp rax gadget 0x40116c、payload shellcode+40字节填充+返回地址与exp一致；未复跑
url: /docs/binary/pwn/stack/binary-pwn-stack-negative-index-fgets-return-address-jmp-rax-shellcode/
draft: false
kb_aliases:
- 负数下标 OOB 写
- fgets 覆盖自身返回地址
- jmp rax 栈 shellcode
- 菜单索引校验绕过
- 有符号下标下界缺失
---

## 一句话结论

菜单程序用 `scanf("%d", ...)` 把用户输入读进数组首元素后只判断 `if (计数 > 输入值)`，负数天然通过；当输入下标为 -1 时，`fgets(&数组[k*(-1)+偏移], 64)` 的写入目标落在当前栈帧下方，64 字节写刚好覆盖**这条 fgets 调用自身的返回地址**；fgets 返回时把目标缓冲区地址留在 rax，把返回地址改成 `jmp rax` gadget 即可跳入刚写入的 shellcode（要求栈可执行，无需泄露地址）。

## 原理

- **有符号下标与缺失的下界检查**：反编译代码里 `int v1[182]` 是收件人数据数组，`idx` 是计数；菜单选项 2 读入要发送的下标到 `v1[0]`，随后只做 `if (idx > v1[0])` 比较——只要输入负下标，计数恒大于它，检查通过。
- **写入点被前移**：实际写入为 `fgets((char *)&v1[18 * v1[0] + 3], 64, stdin)`。下标为 -1 时目标 = `&v1[-15]`，按反汇编布局（v1 在 rbp-0x2E4、fgets 调用时 rsp 在 rbp-0x2F0 附近）落在调用时栈指针下方约 0x28 处。
- **覆盖 fgets 自己的返回地址**：x64 下 call 指令把返回地址压栈在 `[rsp]`；目标地址 + 0x28 恰好是该槽位，64 字节的 fgets 写入从目标开始覆盖到 `[rsp+0x28]` 之后，把 fgets 的返回地址改成攻击者数据。fgets 读取结束后按被改写的返回地址跳转。
- **jmp rax 用返回值做跳板**：`fgets` 的返回值就是目标缓冲区地址（rax）。把返回地址填成模块内的 `jmp rax` gadget，fgets 返回瞬间即跳到刚写入的缓冲区起始处执行 shellcode——不需要知道栈地址，也不受 ASLR 影响，因此一次输入即可完成。
- **为什么需要栈可执行**：shellcode 位于栈上，程序必须未开启 NX（原文 checksec 为栈可执行；文章按「栈溢出 shellcode 题」定位）。若 NX 开启则需改走 ROP/栈迁移。
- **布局计算**：目标到返回地址槽的距离由目标下标公式与编译布局决定（本例 0x28）；payload 为该距离内的 shellcode+NOP 填充，紧跟 8 字节 `jmp rax` 地址，再向后用 NOP 填充到 64 字节内即可。

## 触发条件

- 程序提供「元素下标/序号」输入，用有符号整数接收并只做上界比较（缺少 `>= 0` 下界检查）。
- 写入目标由下标线性计算 `&array[scale*idx+off]`，且使用 fgets/read/strcpy 等可控长度或固定长度的写入，单次写入能覆盖当前调用栈帧的返回地址区域。
- 栈可执行（NX 关闭），模块内存在 `jmp rax`（或 `call rax` 等跳转返回寄存器的 gadget）。
- 菜单交互能够走到该写入分支（原文先创建一条收件人记录，使计数为 1，再发送下标 -1 的「消息」）。

## 利用步骤

1. 反编译确认下标为 int、检查只有上界；记录写入表达式与数组在栈帧中的位置。
2. 在 fgets 调用处下断点，查看目标地址与 `[rsp]`（fgets 返回地址槽）的差值，确定 payload 中返回地址的偏移（本例 0x28）。
3. 组装 `shellcode + NOP 填充到偏移 + p64(jmp_rax)`；总长不超过 64 字节（fgets 最多写 63 字节 + NUL）。
4. 菜单：选项 2 输入负数下标（如 -1），随后提交 payload 作为「消息」。
5. fgets 完成读取后按被覆盖的返回地址跳到 `jmp rax`，rax 指向 payload 起始，执行 shellcode 拿到 shell。

## PoC

```python
from pwn import *
context.arch = "amd64"
jmp_rax = 0x40116c                       # 模块内 jmp rax gadget（无 PIE）
shellcode = b"\x31\xf6\x48\xbf\xd1\x9d\x96\x91\xd0\x8c\x97\xff\x48\xf7\xdf\xf7\xe6\x04\x3b\x57\x54\x5f\x0f\x05"
payload = shellcode.ljust(40, b"\x90") + p64(jmp_rax)   # 40 = 目标到返回地址槽的距离
# 菜单：选项1 创建收件人（名 8 字节），选项2 下标填 -1，消息填 payload
```

偏移 40 与 gadget 0x40116c 为原文样本值，换二进制需按断点实测重新计算；原文 PoC 未在本机复跑。

## 变体与关联

- 同类有符号下标/负偏移原语：[[binary-pwn-signed-index-scale-wrap-adjacent-fd]]、[[binary-pwn-stack-abs-intmin-negative-remainder-stack-overflow]]、[[binary-pwn-stack-iot-httpd-custom-aes-negative-index-marker-overflow-orw]]。
- 寄存器跳转执行栈 shellcode 的其它样本：[[ctf-pwn-call-eax-stack-shellcode-byte-inc1]]（call eax + 栈 shellcode，思路同构）。
- 变体：返回寄存器不是 rax 时换 `jmp rdx`/`jmp rcx` 等；写入长度不足覆盖返回地址时可分多次写或用相邻槽位拼接；栈不可执行时改 ROP 或 mprotect。
- 边界：编译器把下标改为无符号或补充下界检查、数组不使用栈、写入长度被严格限制且目标远离返回地址槽时，本手法不成立。

## 检测与防御

- 检测：菜单类程序出现负数/超大下标请求；写入函数目标地址落在当前栈帧外（低于 rsp）；返回地址指向栈地址或 `jmp/call 寄存器` gadget；进程代码段在栈上执行（NX 关闭）。
- 防御：下标统一使用无符号类型并与数组长度同时做上下界检查；禁止用用户下标直接计算写指针；开启 NX/栈不可执行、CET shadow stack；使用带边界检查的容器与安全字符串函数。
