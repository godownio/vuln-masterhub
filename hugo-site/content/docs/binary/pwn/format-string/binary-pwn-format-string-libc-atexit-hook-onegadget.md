---
id: binary-pwn-format-string-libc-atexit-hook-onegadget
title: exit 利用面：任意写覆盖 libc 的 __libc_atexit 钩子为 one_gadget，程序退出时 RUN_HOOK 直接调用
type: scenario
domain: binary
path: binary/pwn/format-string
technique: format-string-write-libc-atexit-hook-onegadget
tags:
- pwn
- format-string
- exit-hook
- libc
- one-gadget
- arbitrary-write
- full-relro
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1272
  verified_at: '2026-12-14T20:50:44+08:00'
  notes: 已对照原文与图01/02核对：exit→__run_exit_handlers→RUN_HOOK(__libc_atexit) 无 PTR_DEMANGLE 间接调用、libc 2.19 偏移 0x1e66c8、EXP 中 libc leak 偏移 0x10d024、stack/canary 索引 39/40、atexit_stack_diff 公式、one_gadget 0xe2383 与原文逐项一致；图01 为 call QWORD PTR [rbx] 处 rbx 指向 __libc_atexit 值，图02 为拿到 shell 后 cat flag。dedup 最接近候选为 _rtld_global/_dl_fini 与 malloc_hook 卡，目标与调用路径不同，非同链；libc 2.19 仅为题目环境版本、非受影响区间，未设 affected_versions；tag ctf 为通用类别标签；标题/别名/正文无比赛名；PoC 未本机复跑。
url: /docs/binary/pwn/format-string/binary-pwn-format-string-libc-atexit-hook-onegadget/
draft: false
kb_aliases:
- __libc_atexit 劫持
- exit 钩子 one_gadget
- RUN_HOOK __libc_atexit
- 格式化字符串写退出钩子
- Full RELRO 下 exit 劫持
- off_1E66C8
---

## 一句话结论

Full RELRO 使 GOT 不可写时，可把格式化字符串的任意写指向 libc 可写数据段中的 `__libc_atexit` 钩子：`exit()` 进入 `__run_exit_handlers` 处理完 atexit 链表后执行 `RUN_HOOK(__libc_atexit, ())`，该处是**没有 PTR_DEMANGLE 的直接间接调用**；把钩子覆盖为 one_gadget，程序正常退出时即跳转拿 shell。本文用题目自定义 printf 的输出偏移写完成覆盖（libc 2.19 中 `__libc_atexit` 偏移 0x1e66c8）。

## 原理

- **exit 调用链**：`exit(status)` → `__run_exit_handlers(status, &__exit_funcs, true, true)`：先 `__call_tls_dtors()`，再按 `__exit_funcs` 链表执行 atexit/on_exit 回调，最后 `RUN_HOOK(__libc_atexit, ())`，然后 `_exit(status)`。
- **__libc_atexit 是独立钩子列表**：glibc 用 `DEFINE_HOOK(__libc_atexit, (void))` 定义该 hook；`RUN_HOOK` 展开为遍历 hook 数组逐个 `(*fn)()`。它位于 libc 的可写数据段（原文 libc 中为 `off_1E66C8 dq offset fcloseall_0`，相对 libc 基址偏移 0x1e66c8），Full RELRO 只保护 ELF 自身 GOT，不保护 libc 数据段。
- **无指针保护**：与 `__exit_funcs` 里经 `PTR_DEMANGLE` 的 `f->func.*.fn` 不同，`RUN_HOOK(__libc_atexit, ())` 对该钩子做的是普通间接调用，不需要知道 `pointer_chk_guard`，一次任意写即可。
- **任意写来源**：题目自定义 printf 存在格式化漏洞；其输出缓冲位于栈上，`%<width>x` 的宽度决定写入位置前进的字节数，宽度取 `栈地址 - (libc_base+__libc_atexit偏移) - 栈内偏移 + 8`（无符号回绕成巨大值）即可把紧随其后的 8 字节 one_gadget 写到 `__libc_atexit`。更一般地，任何任意写原语（堆溢出、UAF、任意地址写）都可直接写该钩子。
- **为什么稳定**：钩子在 `_exit` 之前被无条件调用一次，不依赖 IO 链、vtable 检查或退出时链表遍历；one_gadget 的寄存器/栈约束按目标 libc 选择即可。

## 触发条件

- 程序以 `exit()`/从 main 返回正常退出（不是 `_exit`/`syscall exit`）。
- 具备任意写或格式化字符串写原语，并能泄露 libc 基址。
- 目标 libc 含 `__libc_atexit` 钩子且偏移已知（glibc 各版本偏移不同，原文 libc 2.19 为 0x1e66c8，需在 IDA/gdb 中核对 `&__libc_atexit`）。
- Full RELRO/PIE 只是排除 GOT 写，不影响本路径。

## 利用步骤

1. 用格式化字符串泄露 libc 基址（如 `%lx` 取返回地址附近的 libc 指针），必要时同时泄露栈、canary、程序基址。
2. 在目标 libc 中定位 `__libc_atexit`：IDA 符号/`gdb p &__libc_atexit`，或搜 hook 列表初始化值（如 `fcloseall`）。
3. 计算写入地址 `libc_base + offset` 与写原语的偏移（自定义 printf 场景为栈地址差；其他原语直接用目标地址）。
4. 写入 one_gadget 地址（选择满足约束的 gadget）。
5. 让程序执行到 `exit`/main 返回，`RUN_HOOK(__libc_atexit, ())` 调用 one_gadget 拿 shell。

## PoC

```python
# 原文利用片段（自定义 printf 的输出偏移写）
libc.address = int(leak[2], 16) - 0x10d024
stack = int(leak[39], 16)
one_gadget = libc.address + 0xe2383
atexit_stack_diff = stack - (libc.address + 0x1e66c8) - 0x390 + 8
pl = "%{}x{}".format(atexit_stack_diff, p64(one_gadget))
s.sendlineafter("comment?", pl)   # 退出时 __libc_atexit 被调用
s.interactive()
```

```text
exit() → __run_exit_handlers → __call_tls_dtors → 遍历 __exit_funcs
       → RUN_HOOK(__libc_atexit, ()) → call [__libc_atexit] → one_gadget
```

## 变体与关联

- **__exit_funcs 链表**：伪造 `exit_function_list`，但函数指针受 `PTR_DEMANGLE` 保护，需要泄露/改写 `pointer_chk_guard`，见 [[binary-pwn-heap-exit-initial-largebin-tls-key-forge]]。
- **_rtld_global 退出钩子**：`exit→_dl_fini` 调用 `_dl_rtld_lock_recursive/_dl_rtld_unlock_recursive`，glibc < 2.34 有效，见 [[binary-pwn-heap-exit-hook-onegadget-negative-size-arbitrary-write]]、[[binary-pwn-heap-mmap-near-libc-size-snapshot-stdout-leak-exit-hook]]。
- **TLS dtor 列表**：`__call_tls_dtors` 在 atexit 之前执行，`tls_dtor_list` 同样是无 PTR_DEMANGLE 的函数指针链。
- 有 `__free_hook`/`__malloc_hook` 的低版本 libc 也可用格式化字符串直接写 hook，本卡适用于 hook 被移除或更偏好 exit 路径的场景。
- 边界：目标用 `_exit` 直接退出、libc 版本无该钩子或偏移不符、one_gadget 约束不满足时失效。

## 检测与防御

- 检测：二进制/流量中出现大宽度 `%<巨大数字>x` 等格式化字符串写特征；退出前 libc 数据段出现指向非法地址的钩子；崩溃在 `__run_exit_handlers` 的间接调用处。
- 防御：安全敏感进程用 `_exit` 跳过退出钩子；格式化字符串一律用常量格式串（`printf("%s", buf)`）；编译时启用 FORTIFY、运行时检测异常格式串；one_gadget 依赖的 execve 路径可用 seccomp 限制。
