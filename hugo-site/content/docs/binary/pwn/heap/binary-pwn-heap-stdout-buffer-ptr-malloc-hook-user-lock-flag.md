---
id: binary-pwn-heap-stdout-buffer-ptr-malloc-hook-user-lock-flag
title: stdout 覆写+缓冲指针任意读写打 __malloc_hook：_flags 必须置 _IO_USER_LOCK(0x8000) 否则 printf 取锁自旋；%n 可经 __readonly_area→fopen 触发 malloc
type: scenario
domain: binary
path: binary/pwn/heap
technique: stdout-buffer-ptr-malloc-hook-user-lock-flag
tags:
- pwn
- heap
- glibc
- io-file
- stdout
- arbitrary-read
- arbitrary-write
- malloc-hook
- one-gadget
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1290
  verified_at: '2026-12-15T05:46:49+08:00'
  notes: 已对照原文及 3 张截图逐张核对：stdout 任意读（_flags&~8|0x800、write_base=read@got、read_end=write_base、write_ptr=+8、fileno=1）、任意写（write_ptr=__malloc_hook、write_end=+8）、_IO_USER_LOCK 0x8000 必置（_IO_acquire_lock_clear_flags2 汇编 and eax,0x8000）、%n 经 __readonly_area→fopen(/proc/self/maps) 触发 malloc、one_gadget 写 malloc_hook 均与原文一致；原文未给完整 exp 脚本，未独立复现。卡片文本已无比赛名；已把关联小节『解析』笔误改为『关联』。dedup top 非自身候选为 iofile-buffer-ptr-fwrite-fread-arbitrary-rw（通用条件）、stdout-partial-overwrite-libc-leak（仅泄露）、snprintf-format-nul-bypass-tcache-stdout-malloc-hook（不同入口）等，均 related 不同链，保留成立。dup-scan 无涉及 pair。
url: /docs/binary/pwn/heap/binary-pwn-heap-stdout-buffer-ptr-malloc-hook-user-lock-flag/
draft: false
kb_aliases:
- _IO_USER_LOCK 0x8000
- printf 取锁死循环 stdout
- 百分号 n 触发 malloc
- __readonly_area fopen malloc
- stdout 任意读写 malloc_hook
---

## 一句话结论

溢出只能覆写 `stdout` 结构体（vtable 会被程序修正）时：先布置 `_IO_write_base/_IO_write_ptr` 让 `fwrite/printf` 把 GOT 内容当待刷缓冲输出（任意读泄 libc），再把 `_IO_write_ptr/_IO_write_end` 指到 `__malloc_hook`/`__malloc_hook+8` 改写为 one_gadget（任意写）；关键细节是 `_flags` 必须带 `_IO_USER_LOCK(0x8000)`，否则 `printf` 的 `_IO_acquire_lock_clear_flags2` 会自旋；触发 malloc 可用 `%n`（`__readonly_area` 里 `fopen("/proc/self/maps")` 会 malloc）或大流量输出。

## 原理

- **任意读（泄 libc）**：`_flags &= ~8`（清 `_IO_NO_WRITES`）、`_flags |= 0x800`（`_IO_CURRENTLY_PUTTING`）、`_IO_write_base = read@got`、`_IO_read_end = _IO_write_base`、`_IO_write_ptr = read@got + 8`、`_fileno = 1`。`fwrite/printf` 经 `_IO_new_file_xsputn` 判断缓冲已满（`_IO_write_end == _IO_write_ptr`）后走 `_IO_OVERFLOW → _IO_do_write(f, _IO_write_base, _IO_write_ptr - _IO_write_base)` → `write(1, read@got, 8)`，把 GOT 内容打到 stdout。
- **任意写（打 __malloc_hook）**：`_IO_write_ptr = __malloc_hook`、`_IO_write_end = __malloc_hook + 8`（同样清 8 置 0x800）；`fwrite/printf` 经 `_IO_new_file_xsputn` 的 `if (count > 0) memcpy(f->_IO_write_ptr, s, count)` 把可控输出直接拷到 `__malloc_hook`。
- **_IO_USER_LOCK(0x8000) 必须置位**：`printf` 进入时调 `_IO_acquire_lock_clear_flags2(stdout)`，汇编为 `mov eax,[rbx]; and eax,0x8000; jne ...`；`_flags` 不含 0x8000 时会走锁获取路径（自旋等待），导致 exp 卡死，所以覆盖的 `_flags` 要 `|= 0x8000`。
- **触发 malloc**：`__malloc_hook` 只有在 malloc 时生效。除大流量输出触发外，可用带 `%n` 的 `printf`：`%n` 路径调用 `__readonly_area` 判断地址可写性，其间 `fopen("/proc/self/maps")` 会 malloc 申请空间，从而触发 hook。

## 触发条件

- 有能把伪造 FILE 结构写进 `stdout` 的溢出/任意写；目标 libc 为有 `__malloc_hook` 的版本（glibc ≤ 2.33）；
- 程序会调用 printf/fwrite 等标准输出函数且 vtable 不被篡改也走上述缓冲指针路径；
- 需要 one_gadget 约束可满足（原文复现环境为带 __malloc_hook 的 glibc）。

## 利用步骤

1. 用溢出覆盖 stdout 的 `_flags`（`&~8 | 0x800 | 0x8000`）、`_IO_write_base = read@got`、`_IO_read_end = write_base`、`_IO_write_ptr = read@got+8`、`_fileno = 1`，调用输出泄露 libc。
2. 计算 one_gadget 与 `__malloc_hook` 地址。
3. 重新布置 stdout：`_flags = &~8 | 0x8000`（可加 0x800）、`_IO_write_ptr = __malloc_hook`、`_IO_write_end = __malloc_hook + 8`，输出 one_gadget 字节写入 hook。
4. 触发 malloc（如 `%n` 或大量输出）命中 one_gadget 拿 shell。

## PoC

```python
io = IO_FILE_plus()
flag = 0
flag &= ~8
flag |= 0x800 | 0x8000          # _IO_CURRENTLY_PUTTING | _IO_USER_LOCK
# 1) 任意读: 泄露 read@got
io._flags = flag
io._IO_write_base = pro_base + elf.got['read']
io._IO_read_end = io._IO_write_base
io._IO_write_ptr = io._IO_write_base + 8
io._fileno = 1
# 2) 任意写: 覆盖 __malloc_hook
io2 = IO_FILE_plus()
io2._flags = flag
io2._IO_write_ptr = malloc_hook
io2._IO_write_end = malloc_hook + 8
# 随后写入 one_gadget，再用 %n 触发 malloc
```

## 变体与关联

- 通用条件与字段偏移见 [[binary-pwn-heap-iofile-buffer-ptr-fwrite-fread-arbitrary-rw]]。
- 变体：任意读也可用 `_IO_read_ptr < _IO_read_end` 的 underflow 快速路径；`_flags |= _IO_IS_APPENDING(0x1000)` 可替代 `_IO_read_end == _IO_write_base` 跳过 seek 分支。
- 关联：stdout 部分覆写泄露 [[binary-pwn-heap-stdout-partial-overwrite-libc-leak]]；FSOP 伪造 vtable。
- 关联：1 字节 NUL 改 stdin 指针的链见 [[binary-pwn-heap-stdin-buf-base-nullbyte-redirect-malloc-hook]]。

## 检测与防御

- 检测：stdout 的 `_flags` 出现 0x8000/0x800 组合且 `_IO_write_base/_IO_write_ptr` 指向 GOT 或 hook；异常 malloc 触发点。
- 防御：修复溢出原语；升级 glibc 移除 __malloc_hook；启用 vtable 校验（本手法不碰 vtable，需额外 FILE 完整性/CFI 或 RASP）；限制 stdout 使用场景。
