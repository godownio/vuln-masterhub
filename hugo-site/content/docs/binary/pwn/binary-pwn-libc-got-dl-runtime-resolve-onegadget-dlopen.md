---
id: binary-pwn-libc-got-dl-runtime-resolve-onegadget-dlopen
title: 仅一次任意写：改 libc GOT 中 _dl_runtime_resolve_xsavec 槽为 one_gadget，借 dlopen 惰性绑定触发
type: scenario
domain: binary
path: binary/pwn
technique: libc-got-dl-runtime-resolve-onegadget-dlopen
tags:
- pwn
- arbitrary-write
- got
- lazy-binding
- one-gadget
- dlopen
- libc
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1254
  verified_at: '2026-12-14T14:32:24+08:00'
  notes: 已对照原文核对：一次任意写改 _GLOBAL_OFFSET_TABLE_+16 的 _dl_runtime_resolve_xsavec 槽、借 dlopen 惰性绑定触发，偏移与原文一致；原文自述本地不稳定。
url: /docs/binary/pwn/binary-pwn-libc-got-dl-runtime-resolve-onegadget-dlopen/
draft: false
kb_aliases:
- _dl_runtime_resolve_xsavec
- _GLOBAL_OFFSET_TABLE_+16
- dlopen 触发 one_gadget
- 一次任意写 getshell
- libc GOT 劫持
- 惰性绑定解析槽
---

## 一句话结论

当程序只给一次任意 8 字节写、随后调用 `dlopen("libc.so.6", 1)` 时，可以把 libc 内 `_GLOBAL_OFFSET_TABLE_+16` 处保存的 `_dl_runtime_resolve_xsavec` 函数指针改成 one_gadget；dlopen 内部下一次 PLT 惰性绑定会经该槽跳转，直接执行 one_gadget。

## 原理

- **可写的解析槽**：主程序即使 Full RELRO，也只保护自己的 GOT；libc 的 GOT 仍然可写。原文一次写直接打到 `libc.address + 0x5f4010`（即 `_GLOBAL_OFFSET_TABLE_+16`），该槽原值为 `_dl_runtime_resolve_xsavec`（gdb 中 `telescope` 可见）。
- **惰性绑定机制**：未解析的 PLT 调用会跳到动态链接器的解析函数 `_dl_runtime_resolve_xsavec`；把该函数指针改掉后，下一次惰性解析就会跳到攻击者指定的地址。
- **触发点**：程序随后调用 `dlopen("libc.so.6", 1)`；原文在 `_dlerror_run` 中看到 `call _dl_catch_error@plt`，该 PLT 调用会触发解析，于是执行 one_gadget（原文写 `libc+0x10a38c`）。
- **为什么可行**：只给一次写时，传统 hook（`__free_hook` 等）需要后续以合适参数触发、`__malloc_hook` 需要额外调栈帧，而解析槽由程序自己的 `dlopen` 路径必然触发，且一次 8 字节写即可完成。
- **稳定性**：原文远程一次成功；本地最初失败、之后重试也成功，说明效果受 one_gadget 约束与运行时状态影响，需要按目标 libc 调整。

## 触发条件

- 存在一次任意 8 字节写（原文菜单循环 `for i < N: Addr; Value; write(addr, value)`），且后续会调用 `dlopen` 或任何未解析的 PLT 函数。
- libc 基址已知；目标 libc 版本已知，能确定解析槽偏移与 one_gadget 偏移。
- one_gadget 的约束在触发点满足（必要时换其它 one_gadget）。

## 利用步骤

1. 用程序的泄漏/给定信息拿到 libc 基址。
2. 计算解析槽地址 `libc_base + 0x5f4010` 与 one_gadget 地址 `libc_base + 0x10a38c`。
3. 用唯一一次任意写把 one_gadget 写到解析槽。
4. 等待/触发程序的 `dlopen("libc.so.6", 1)`，其内部 PLT 解析跳到 one_gadget，拿 shell 后读 flag。

## PoC

```text
Addr:  libc_base + 0x5f4010      # _GLOBAL_OFFSET_TABLE_+16 (_dl_runtime_resolve_xsavec 槽)
Value: libc_base + 0x10a38c      # one_gadget
# 随后程序调用 dlopen("libc.so.6", 1)，内部 _dl_catch_error@plt 触发解析
```

偏移对应原文目标 libc；换环境需重新确认 `_GLOBAL_OFFSET_TABLE_+16` 与 one_gadget 偏移。

## 变体与关联

- 变体：同一题的约束放宽时走其它路径——5 次写且可调 libc 函数、参数可控时直接 `system("/bin/sh")`/`execve("/bin/sh",0,0)`；1 次写且参数不可控时改 `__free_hook`/`__malloc_hook`/`__realloc_hook`；2 次写时组合 `__malloc_hook=realloc+8`、`__realloc_hook=one_gadget`，借 dlopen 内部 malloc 触发。
- 关联：libc 内部 GOT 劫持 Full RELRO 绕过 [[binary-pwn-libc-got-plt-hijack-full-relro-bypass]]（改 strlen 槽）；主程序 GOT 惰性绑定劫持 [[binary-pwn-setuid-got-plt-lazy-binding-hijack]]；`__malloc_hook`/`__realloc_hook` 组合 [[binary-pwn-heap-glibc223-uaf-fastbin-dup-malloc-hook-realloc-onegadget]]、[[binary-pwn-format-string-malloc-hook-one-gadget]]。
- 边界：libc 版本/偏移不匹配；解析槽已被解析或不可写；触发点 one_gadget 约束不满足；程序不调用任何未解析 PLT。

## 检测与防御

- 检测：任意写原语打向 libc 数据段/GOT 区域（尤其是 `_GLOBAL_OFFSET_TABLE_` 附近）；运行中 `_dl_runtime_resolve` 指针被改为 libc 代码段其它位置。
- 防御：消除任意写漏洞是根本；主程序 `-Wl,-z,now` 只能减少主程序自身的 PLT 解析面，libc 内部的惰性绑定槽仍然存在，需配合 CFI/CET 与库层加固；监控对 libc GOT/数据段区域的异常写。
