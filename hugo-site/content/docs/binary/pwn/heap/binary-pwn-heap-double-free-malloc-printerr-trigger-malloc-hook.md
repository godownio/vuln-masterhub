---
id: binary-pwn-heap-double-free-malloc-printerr-trigger-malloc-hook
title: double free 触发 malloc_printerr 间接触发 __malloc_hook：写完 one_gadget 后无需再发起 malloc，连续 free 同一块即 getshell
type: scenario
domain: binary
path: binary/pwn/heap
technique: double-free-malloc-printerr-internal-malloc-trigger-hook
affected_versions: glibc 2.23（原文 exp 使用 libc-2.23.so）
tags:
- pwn
- heap
- glibc-2.23
- malloc-hook
- one-gadget
- double-free
- malloc-printerr
- trigger
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1205
  verified_at: '2026-12-14T02:10:12+08:00'
  notes: 已对照原文与全部16张截图核对：double free fasttop触发malloc_printerr、内部malloc走到已写入one_gadget的__malloc_hook、原文0xf02a4约束与收尾现象均与截图一致；libc-2.23为原文exp显式版本；未复跑exp
url: /docs/binary/pwn/heap/binary-pwn-heap-double-free-malloc-printerr-trigger-malloc-hook/
draft: false
kb_aliases:
- malloc_printerr 触发 malloc
- double free 触发 __malloc_hook
- fasttop 触发 one_gadget
- 无需 add 触发 malloc_hook
- 错误路径触发 hook
- House of Roman 收尾触发
---

## 一句话结论

在已经把 one_gadget/system 写进 `__malloc_hook` 之后，不必再通过程序菜单发起一次 malloc 去触发：连续 `free` 同一个 fastbin 块会命中 glibc 的 double free 检测并调用 `malloc_printerr`，而错误打印路径 `__libc_message` 构造输出消息时会内部调用 libc 的 `malloc`，`__libc_malloc` 进入时先检查 `__malloc_hook`，于是 hook 被执行、one_gadget 拿到 shell；原文以连续两次 `free(18)` 收尾，进程打印 `double free or corruption (fasttop)` 后直接执行 `cat flag` 成功。

## 原理

- **double free 检测点**：`_int_free` 对 fastbin 范围块检查 `fasttop`（fastbin 链头）；第二次 free 同一块时 `fasttop == p`，走 `malloc_printerr("double free or corruption (fasttop)")`。这条错误路径不需要堆布局再满足其他条件，只要同一索引被 free 两次（free 后不置空/UAF）即可稳定进入。
- **malloc_printerr 为什么会调用 malloc**：`malloc_printerr` 调 `__libc_message(do_abort, ...)` 打印错误并 abort；`__libc_message` 在把格式化字符串拆成输出列表时需要分配缓冲区（`struct str_list` 节点/字符串拷贝），内部调用 libc 的 `malloc`（`__libc_malloc`）。
- **hook 在 malloc 入口先被检查**：`__libc_malloc` 的第一步就是读取 `__malloc_hook`，非空则直接 `(*hook)(bytes, RETURN_ADDRESS(0))` 并返回，不走实际分配。因此 printerr 的错误处理本身等价于一次可控的 malloc 调用，已写入的 one_gadget 在此被调用。
- **为什么能 getshell**：hook 被以 `(size, caller)` 两个参数调用；one_gadget 只要求寄存器/栈满足其约束（原文用 libc-2.23 的 `0xf02a4`，约束为 `[rsp+0x50] == NULL`，在该调用栈下满足），即可 `execve("/bin/sh")`。约束不满足时换其他 gadget 或改写成 `system` 并控制参数。
- **为什么用 double free 收尾**：触发发生在分配器的错误处理路径，不依赖程序后续的菜单/add 调用；即使程序在 hook 写入后不再提供 malloc 入口（或入口受限），也能触发。代价是 `malloc_printerr` 随后会 abort，进程在 shell 接管后终止，属于一次性触发。
- **版本边界**：依赖 `__malloc_hook` 存在（glibc ≤2.33，2.34 起 hooks 被移除）以及 `__libc_message` 内部使用 malloc；较新版本的错误路径/内存分配实现可能不同，需按目标 libc 实测。原文环境为 libc-2.23。

## 触发条件

- glibc 保留 `__malloc_hook`（原文实测 libc-2.23；2.34+ 失效）。
- 已能向 `__malloc_hook` 写入 one_gadget/system（前置链可为 House of Roman、fastbin dup、unsorted bin attack 等）。
- 程序存在可重复 free 的索引：free 后指针不置空（UAF），或能对同一块再次调用 free。
- one_gadget 约束在 `malloc_printerr` 调用栈下满足；否则改用约束更宽的 gadget 或 system+受控参数。

## 利用步骤

1. 用任意前置链把 `__malloc_hook` 改成 one_gadget 地址（本卡不展开）。
2. `free(idx)` 一次，让目标 fastbin 块成为链头（`fasttop`）。
3. 再次 `free(idx)`：`_int_free` 检测到 `fasttop == p`，调用 `malloc_printerr`。
4. `__libc_message` 内部 malloc → `__malloc_hook` → one_gadget 执行 → shell；进程随后 abort，尽快接管交互。

## PoC

```python
# 前置：__malloc_hook 已写入 one_gadget（House of Roman / fastbin dup / unsorted bin attack 等链）
free(idx)      # 块进入 fastbin 头部
free(idx)      # fasttop double free -> malloc_printerr -> 内部 malloc -> __malloc_hook
io.interactive()
```

原文收尾现象（exp 输出）：

```text
*** Error in `./<binary>': double free or corruption (fasttop): 0x0000555555757250 ***
$ cat flag
flag{...}
```

说明：报错后直接出现 shell，证明 printerr 路径触发了已写入的 hook；原文环境关闭 ASLR 并写死 libc 低位，未在本机复跑。

## 变体与关联

- House of Roman 完整链见 [[binary-pwn-heap-house-of-roman-fastbin-unsortedbin-malloc-hook-bruteforce]]（其收尾用 add 触发 malloc，本卡补 double free 触发变体，前置链与触发点均不同）。
- 无 show 场景经 stdout 泄 libc、fastbin dup 打 `__malloc_hook` 的链见 [[binary-pwn-heap-no-show-fastbin-unsorted-overlap-stdout-bruteforce-malloc-hook]]（其 PoC 同样以 `free(0); free(0)` 收尾）。
- 触发面变体：任何进入 `malloc_printerr` 的错误都可尝试（`corrupted size vs. prev_size`、fastbin size 校验失败、`malloc(): memory corruption` 等），本质都是借错误路径内部的 malloc 调用；若目标是 `_IO_list_all`/FSOP，则可用 `malloc_printerr` 后的 abort 路径触发 `_IO_flush_all_lockp`（不同 sink，见 [[binary-pwn-heap-house-of-orange-unsortedbin-io-list-all-fsop-system]]）。
- 边界：glibc 2.34+ hooks 移除后失效；错误路径不再内部 malloc、one_gadget 约束不满足、printerr 先于 shell 接管 abort 时失败。

## 检测与防御

- 检测：进程 stderr 出现 `double free or corruption (fasttop)`/`malloc(): memory corruption` 后立即出现 `execve("/bin/sh")` 或异常子进程；`__malloc_hook` 非空且指向 libc 内 one_gadget 偏移；fastbin 链上存在重复块或指向 libc 的 fd。
- 防御：free 后立即置空索引并校验已释放状态，杜绝重复 free；升级 glibc 到移除 hooks 的版本；开启 tcache key/safe-linking；启用 `MALLOC_CHECK_`/ASAN 使堆异常在开发期暴露。
