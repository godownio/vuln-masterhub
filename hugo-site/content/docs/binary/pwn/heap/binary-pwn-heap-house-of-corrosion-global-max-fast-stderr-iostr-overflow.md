---
id: binary-pwn-heap-house-of-corrosion-global-max-fast-stderr-iostr-overflow
title: House of Corrosion（glibc 2.27/2.29）：改 global_max_fast 获得 fastbin 任意写，transplant 篡改 stderr 经 _IO_str_overflow 起 shell
type: scenario
domain: binary
path: binary/pwn/heap
technique: house-of-corrosion-global-max-fast-stderr-iostr-overflow
tags:
- pwn
- heap
- glibc
- global-max-fast
- fastbin
- stderr
- file-stream
- vtable
- house-of
- no-leak
cve: []
affected_versions: glibc 2.27、glibc 2.29（原文标记）
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1239
  verified_at: '2026-12-14T09:58:13+08:00'
  notes: 已对照原文与图01-15核对：fastbinY=0x7ffff7dcfc50、stderr._IO_buf_end=0x7ffff7dd06c0 与 size=(delta*2)+0x20=0x1500 计算一致（图01-05）；transplant 原语图示（图06-09）；largebin size=0x735、unsortedbin attack 后 global_max_fast=0x7ffff7dcfca0（图10-13）；_IO_2_1_stderr_ 改写结果 _flags=0、_IO_write_ptr=0x7fffffff、_IO_buf_base=0x4becb、_IO_buf_end=__GI__default_morecore、vtable 指向堆（图14）；2.29 vmmap 与 link_map l_ns=0x1（图15）。卡内 2.27 六步链（transplant __default_morecore→_IO_buf_end、_IO_buf_base+_IO_buf_end=onegadget、_flags=0、_IO_write_ptr、stderr+0xe0 call rax、vtable=IO_str_jumps-0x10、二次改 global_max_fast、malloc 0x3b00 触发 assert）与原文及 demo 代码一致；2.29 变体（tcache dup、DW.ref.__gcc_personality_v0→__sync、add rsi,r8;jmp rsi、_rtld_global._dl_ns/link_map l_ns/l_addr 绕 vtable check）与原文描述一致。affected_versions glibc 2.27/2.29 为原文明确标记。未验证点：2.27 demo 未复跑、2.29 原文仅原理说明，卡内 confidence medium 恰当。
url: /docs/binary/pwn/heap/binary-pwn-heap-house-of-corrosion-global-max-fast-stderr-iostr-overflow/
draft: false
kb_aliases:
- House of Corrosion
- global_max_fast 任意写
- fastbin 任意地址写
- stderr 文件流劫持
- IO_str_jumps
- transplant 原语
- 无泄露堆利用
---

## 一句话结论

House of Corrosion 是针对 glibc 2.27/2.29 的无泄露堆利用：先用 unsortedbin/largebin attack 把 `global_max_fast` 改成很大的堆地址，使普通大小的 chunk 也进入 fastbin；再按 `size = (target - fastbinY) * 2 + 0x20` 选取 chunk 大小，借 free + UAF 改 fd + malloc 把任意值写到任意地址；最后用 transplant 原语把 libc 指针搬到 stderr 的 `_IO_buf_end`/`_IO_buf_base`，改写 `_flags`、`_IO_write_ptr` 与 vtable 指向 `IO_str_jumps-0x10`，触发 stderr 时经 `_IO_str_overflow` 的 `_s._allocate_buffer` 调用 call rax gadget 起 shell。

## 原理

- **前提**：存在 UAF、能分配较大 chunk（size ≤ 0x3b00）、无需任何泄露（libc 地址靠 4 bit 爆破，1/16 成功率）。
- **global_max_fast 的作用**：malloc 按 `global_max_fast` 判断 chunk 是否走 fastbin；把它改成一个很大的堆地址后，几乎任意大小的 chunk 都能进 fastbin，从而获得「fastbinY 数组之后内存」的可控索引。
- **改写 global_max_fast**：原文主流程用 unsortedbin attack（glibc 2.27 详细步骤）；demo 用 largebin attack——把 0x420 大小的 chunk 释放并 malloc 更大块使其落入 largebin，UAF 改其 `bk = global_max_fast - 0x10`，再 malloc 触发 unlink 写入，`global_max_fast` 变成堆地址。
- **fastbin 任意写**：目标地址与 `fastbinY` 的偏移 delta 决定 chunk 大小 `size = (delta * 2) + 0x20`（原文以 stderr `_IO_buf_end` 0x7ffff7dd06c0 与 fastbinY 0x7ffff7dcfc50 算出 0x1500）。free 该大小 chunk 后目标地址被写入 A 的地址，UAF 改 `A->fd = value`，再 malloc 回 A，value 就写进目标地址。
- **transplant 原语**：预先分配两个同大小块 A、B 并释放，UAF 部分改写 A 的 fd 指向自身（类似 double free），malloc 回 A 后把 size 篡改为 `src_size` 释放，再改回 `dst_size` malloc——把 `src_addr` 处的数据（如 libc .data 中的 libc 地址）转移到 `dst_addr`（stderr 字段）。
- **glibc 2.27 的 stderr 链**：transplant `__default_morecore` 的 libc 地址到 `stderr._IO_buf_end`；写 `_IO_buf_base` 使 `_IO_buf_base + _IO_buf_end = one_gadget`；`_flags = 0` 绕过 `_IO_str_overflow` 检查；`_IO_write_ptr = 0x7fffffff` 保证 `pos >= blen` 进入溢出分支；stdout `_mode = 0` 防止干扰；在 stderr+0xe0（恰为 stdout `_flags` 位置）写 call rax gadget；vtable 指向 `IO_str_jumps - 0x10`；再次把 `global_max_fast` 调整到合适值。
- **触发**：最后一次 malloc 一个大于 global_max_fast 的 chunk，unsortedbin 入 largebin 时检查 NON_MAIN_ARENA（前置把 large chunk 的 size 置为 0x735 等带该位的值）触发 assert 并调用 stderr；stderr 的 vtable `__xsputn` 被换成 `_IO_str_overflow`，其 `_s._allocate_buffer()` 即 stderr+0xe0 的 call rax gadget。
- **glibc 2.29 变体**：条件苛刻（需预先知道 libc 与 ld.so 偏移、能分配释放非常大的 chunk）。用 tcache dup 替代 unsortedbin attack 改 `global_max_fast`；stderr vtable 指向堆、`_flags` 写 `/bin/sh`；transplant `DW.ref.__gcc_personality_v0` 的 libc 地址到伪造 vtable 的 `__sync` 并 partial overwrite 成 `add rsi, r8; jmp rsi` gadget；再通过操作 `_rtld_global._dl_ns` 与 link_map 的 `l_ns`/`l_addr` 绕过 `_IO_vtable_check`，使 `l_addr + wcpcpy 偏移 + 0x26 = system`；触发时 rsi 为 system、rdi 为 `/bin/sh`。

## 触发条件

- 目标二进制存在 UAF（可重复改写已释放 chunk 内容）。
- glibc 版本为 2.27 或 2.29（其他版本布局/检查不同，原文未覆盖）。
- 能分配/释放到 0x3b00 左右的大 chunk（2.29 变体还需更大分配与 libc-ld 偏移）。
- 无泄露时接受 4 bit 爆破（失败会崩溃，可重试）；demo 为方便调试假设 libc 已知。

## 利用步骤

1. 堆风水：按各目标字段（stderr 的 `_IO_buf_end`/`_IO_buf_base`/`_IO_write_ptr`/`_flags`、stdout `_mode`、vtable、global_max_fast 等）与 fastbinY 的偏移计算 `size=(delta*2)+0x20`，预先分配并释放对应大小的 chunk。
2. 释放一个 large chunk，UAF 把其 size 的 NON_MAIN_ARENA 位置 1（如 0x735）。
3. largebin attack：UAF 改 bk 为 `global_max_fast - 0x10`，malloc 触发写入，`global_max_fast` 变成堆地址。
4. 对每个目标字段执行「free 预置 chunk → UAF 写 fd=value → malloc 写回」；libc 地址类字段用 transplant 原语搬运。
5. 依次改写：`_IO_buf_end`（transplant libc 地址）、`_IO_buf_base`（one_gadget 差值）、`_flags=0`、`_IO_write_ptr=0x7fffffff`、stdout `_mode=0`、stderr+0xe0（call rax）、vtable（IO_str_jumps-0x10）。
6. 再次改写 `global_max_fast` 到合适大小。
7. malloc(0x3b00) 触发 largebin 断言 → stderr → `_IO_str_overflow` → call rax 起 shell。

## PoC

```c
/* glibc 2.27 demo 骨架（原文假设 libc 已知，实战需 4bit 爆破） */
unsigned long long libc_base = &system - 324672;
void *A = malloc(0x14f0);          /* size=(target-fastbinY)*2+0x20，此处目标 stderr._IO_buf_end */
/* 1) largebin attack 改 global_max_fast */
free(C);                            /* C 为 0x420 chunk，先 malloc(0x430) 使其入 largebin */
*(uint64_t *)(C + 8) = libc_base + 4118848 - 0x10;  /* bk = global_max_fast - 0x10 */
malloc(0x420);
/* 2) 任意写：free(A) 后目标地址指向 A，UAF 改 fd=value，malloc 写回 */
free(A); *(uint64_t *)A = value; malloc(0x14f0);
/* 3) transplant：把 libc .data 中的地址搬到 stderr 字段 */
free(B); free(A);
*(uint64_t *)A = A - 0x10;          /* fd 指向自身，类 double free */
A = malloc(0x14f0);
*(uint64_t *)(A - 8) = 0x1131; free(A);   /* size=src_size */
*(uint64_t *)(A - 8) = 0x1501; malloc(0x14f0);  /* size=dst_size，完成搬运 */
/* 4) 改写 stderr：_IO_buf_base+_IO_buf_end=one_gadget、_flags=0、
      _IO_write_ptr=0x7fffffff、vtable=IO_str_jumps-0x10、stderr+0xe0=call rax */
/* 5) 调整 global_max_fast 后触发 */
malloc(0x3b00);
```

说明：原文给出完整可编译 demo（含全部 chunk 分配与字段偏移），并在 glibc 2.27 调试得到 stderr 结构改写结果（`_IO_write_ptr=0x7fffffff`、`_IO_buf_base=0x4becb`、`_IO_buf_end=__GI__default_morecore`、vtable 指向堆）；2.29 变体只做原理说明。未在本机复跑，confidence: medium。

## 变体与关联

- 关联：[[binary-pwn-heap-house-of-husk-largebin-global-max-fast-printf-spec-trigger]]——同样借 global_max_fast，但走 printf 格式串/arginfo 表触发，链不同。
- 关联：[[binary-pwn-heap-unsorted-bin-attack-arbitrary-address-write]]——unsortedbin attack 任意地址写原语。
- 关联：[[binary-pwn-heap-glibc229-writable-vtable-fclose-finish-setcontext]]——2.29 下可写 vtable 与 fclose/finish 的另一条利用链。
- 变体：2.27 用 unsortedbin attack、2.29 用 tcache dup 改 global_max_fast；触发点可用其他会调用 stderr 的断言/错误路径。
- 边界：非 2.27/2.29 的 glibc、无法分配大 chunk、UAF 只能写有限字节、爆破失败崩溃、2.29 下 libc-ld 偏移未知时失效。

## 检测与防御

- 防御（目标侧）：升级 glibc 到包含更多堆一致性与 vtable 校验的版本；使用 hardened allocator（scudo 等）；编译期开启 FORTIFY 与堆检查，降低 UAF 可利用性。
- 检测（样本/流量侧）：异常的大 chunk 分配释放序列（0x14xx/0x3axx 等特定 size 反复出现）、stderr 被 close 后仍被写入、进程在 malloc 断言处崩溃（NON_MAIN_ARENA / largebin 一致性检查）。
- 利用侧注意：无泄露时 4 bit 爆破会带来 15/16 的崩溃率，需要可重试的进程模型；`_IO_vtable_check`（2.29+）需按原文绕过才能改 vtable。
