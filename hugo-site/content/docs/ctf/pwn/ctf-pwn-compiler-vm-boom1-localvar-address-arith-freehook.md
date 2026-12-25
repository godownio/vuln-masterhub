---
id: ctf-pwn-compiler-vm-boom1-localvar-address-arith-freehook
title: 编译器类 VM 只允许一次函数调用，用局部变量地址算术定位 __free_hook 并写入 system 后 free("/bin/sh")
type: scenario
domain: ctf
path: ctf/pwn
technique: compiler-vm-localvar-address-arith-freehook
tags:
- ctf
- pwn
- vm
- compiler
- free-hook
- address-arithmetic
- libc
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-23'
updated: '2026-12-09'
verification:
  verified_by: verifier-V1012
  verified_at: '2026-12-09T22:06:55+08:00'
  notes: 已对照原文核对：编译器类 VM 仅一次函数调用、指令内存来自 mmap 且与 libc 偏移固定、*(&a-161542)=&a-620937 把 system 写进 __free_hook、free(/bin/sh) 触发，与原文 PoC 完全一致；dedup 候选菜单堆 UAF/负下标 freehook 链均为不同入口；原文无版本未设 affected_versions；未执行 PoC
url: /docs/ctf/pwn/ctf-pwn-compiler-vm-boom1-localvar-address-arith-freehook/
draft: false
kb_aliases:
- 编译器类 VM
- 变量地址算术 __free_hook
- freehook system 编译器 pwn
---

## 一句话结论

编译器类的 VM 题如果只允许攻击者执行一次函数（main 本身），又不给泄露/多次交互机会，只要编译出的局部变量地址与 libc 的偏移在题目环境里固定，就能在这一次调用里用指针算术 `&a ± 常量` 同时算出 `system` 与 `__free_hook` 的地址，把 `system` 写进 `__free_hook`，再调用 `free("/bin/sh")` 触发 hook 拿到 shell。

## 原理

- **题目形态**：程序接收一段 C 语言风格源码，内部编译/解释执行，但限制只能进行一次函数调用；没有给出多轮交互或输出泄露的机会，常规的“先泄露 libc 再二次利用”在这里不可用。
- **地址关系固定**：调试可见，存放攻击者指令/变量数据的内存是 `mmap` 得到的，且题目环境未开启地址随机化（或 libc 基址固定），因此局部变量 `a` 的地址与 libc 中的 `system`、`__free_hook` 之间存在固定字节偏移。
- **一次调用内的两次寻址**：在 `main` 里定义 `int a;` 后，`&a - 620937`（指针算术，按 `int*` 缩放即减 `620937*4` 字节）落在 `system` 地址；`&a - 161542`（减 `161542*4` 字节）落在 `__free_hook`。于是 `*(&a-161542) = &a-620937;` 即 `__free_hook = system`。
- **触发方式**：随后调用 `free("/bin/sh")`，glibc 的 free 会调用 `__free_hook` 指向的函数，以字符串指针为参数进入 `system("/bin/sh")`。
- **为什么成立**：编译器没有把变量/指针限制在 VM 自己的内存视图里，C 风格的指针算术可以越界到宿主任意地址；而“只能调用一次”的限制只约束调用次数，不约束这一次调用内部能做的任意内存写。题目的库版本、编译选项与 mmap 布局固定时，常量偏移可提前在本地算好。
- **定位常量**：本地用同样的 libc 与启动方式打印 `&a`、`system`、`__free_hook` 地址，按 `(&a - system)/4`、`(&a - __free_hook)/4` 得到源码里的两个魔法常量；环境一致时直接复用。

## 触发条件

- 编译器/解释器类 VM 只允许一次函数调用（或一次性执行），且接受 C 风格源码（含指针算术、数组下标、函数调用）。
- 题目环境关闭 ASLR 或 libc/变量存储区地址固定，使得 `&a` 到 `system`/`__free_hook` 的偏移为常量。
- libc 存在 `__free_hook`（glibc < 2.34）且 `free` 可被源码调用；目标 libc 版本与本地一致。
- 无输出/无二次交互限制无法用常规泄露链绕过。

## 利用步骤

1. 本地复现题目二进制与 libc，写一个最小源码 `main(){int a; ...}` 确定编译器为 `a` 分配的地址，打印/调试得到 `&a`。
2. 计算 `__free_hook = &a - X*4`、`system = &a - Y*4` 的常量 X、Y（与题目环境一致）。
3. 构造一次调用：`main(){int a;a=0x12345677;*(&a-X)=&a-Y;free("/bin/sh");}`。
4. 提交源码；`free("/bin/sh")` 时 `__free_hook` 已被改为 `system`，直接执行 `/bin/sh`。
5. 若环境偏移不同，重新按题目 libc 计算常量；若开启了 ASLR，可尝试用同一调用内的指针泄漏/算术自举先算基址（见关联卡）。

## PoC

原文 PoC：

```python
payload = '''main(){int a;a=0x12345677;*(&a-161542)=&a-620937;free("/bin/sh");}'''
p.sendline(payload)
```

其中 `-161542*4` 字节偏移到 `__free_hook`，`-620937*4` 字节偏移到 `system`（常量随题目 libc/布局而定）。

## 变体与关联

- 变体：若只能调用一次但仍能输出，可先在这一次调用里打印 `&a` 与 libc 指针，再在同一份源码里完成写入（取决于编译器是否允许语句顺序执行）。
- 变体：glibc ≥ 2.34 移除 `__free_hook` 后，可改打 `__malloc_hook`（更老）/`exit_funcs`/FSOP 或直接改返回地址。
- 关联：[[ctf-pwn-compiler-vm-kaleidoscope-bodiless-def-libc-symbol-system]]（同为编译器类 VM：那张卡靠同名无 body 声明直接调用 libc，本卡靠变量地址算术打 hook）；[[ctf-pwn-vmpwn-boom2-no-output-map-stackptr-onegadget-retaddr]]（同为“无泄露、固定偏移算术自举”，但那是汇编类 VM 写返回地址）。

## 检测与防御

- 出题/防御视角：编译器必须对指针算术和变量访问做内存模型隔离（只允许访问 VM 自己的数据区），禁止 C 风格源码越界到宿主地址。
- 开启 ASLR/PIE 并随机化数据区，使“变量地址→libc 符号”的偏移不可预测。
- 限制可调用函数白名单（禁止 `free`/`system` 等宿主符号），或在 seccomp/沙箱中运行编译产物。
