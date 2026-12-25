---
id: binary-pwn-stack-stdout-full-buffer-fgetc-overflow-flush
title: stdout 全缓冲导致 libc 泄露刷不出：ROP 把 rdi 指向 stdout 调 fgetc@plt，经 __uflow→_IO_switch_to_get_mode→_IO_OVERFLOW→_IO_do_write 触发 write(1, buffer)
type: scenario
domain: binary
path: binary/pwn/stack
technique: glibc-stdout-full-buffer-fgetc-uflow-flush
tags:
- pwn
- ret2libc
- glibc
- stdio
- file-structure
- buffer
- leak
- rop
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1026
  verified_at: '2026-12-10T05:04:35+08:00'
  notes: 已对照原文与全部7张图核对：getc 判读指针（img/01）、_IO_2_1_stdout_ flags=0xfbad2884/fileno=1/write_base=0xa11b2a0/write_ptr=0xa11b2cd（img/02/05）、__uflow+321 经 vtable+0x18 调 _IO_file_overflow 且 rsi=0xffffffff（img/03/04）、_IO_file_write+40 write(1,Ret2libc,0x2d)（img/07）均与卡片一致；setvbuf 全缓冲、三路子失败原因、EOF 分支 __write 链路与原文一致。注意：PoC 中 pop_rdi=0x40122b 与 offset=0x48 为原文未给出的示意值，读者需按附件替换；未在本机复跑。路径 binary/pwn/stack 合法，无 sources/URL，wikilink 目标存在，dedup 候选均 related。
url: /docs/binary/pwn/stack/binary-pwn-stack-stdout-full-buffer-fgetc-overflow-flush/
draft: false
kb_aliases:
- fgetc 冲破全缓冲
- Ret2libc's Revenge
- setvbuf 全缓冲泄露
- _IO_switch_to_get_mode
- _IO_new_file_overflow EOF 分支
- stdout 缓冲区刷新
---

## 一句话结论

程序用 `setvbuf(stdout, NULL, _IOFBF, 0)` 把输出设为全缓冲时，ret2libc 第一次用 `puts@plt` 泄露的 libc 地址只是写进 stdout 的 FILE 缓冲区，进程阻塞读输入前不会真正 `write` 到 socket，泄露因此“卡住”；此时用 ROP 把 `rdi` 指向 `stdout`（`_IO_2_1_stdout_`）并调用 `fgetc@plt`，glibc 会依次走 `__uflow` → `_IO_switch_to_get_mode`（`_IO_write_ptr > _IO_write_base`）→ `_IO_OVERFLOW(fp, EOF)` → `_IO_new_file_overflow` 的 `ch == EOF` 分支 → `_IO_do_write` → `_IO_file_write` → `write(1, _IO_write_base, _IO_write_ptr - _IO_write_base)`，把缓冲里 pending 的泄露内容强制刷出。

## 原理

- **全缓冲不会因读输入而刷新**：`setvbuf(stdout, NULL, 0, 0)` 即 `_IOFBF`（全缓冲），只有缓冲区满或显式 `fflush` 才输出；与行缓冲（遇换行）和无缓冲不同，程序随后阻塞在 `read`/`gets` 时 stdout 缓冲不会自动写出。于是 ret2libc 链里 `puts@plt(puts@got)` 生成的泄露先留在 `stdout` 的 `_IO_write_base.._IO_write_ptr` 区间里。
- **fgetc(stdout) 为什么能刷出**：`fgetc`/`_IO_getc` 先判断 `fp->_IO_read_ptr >= fp->_IO_read_end`（stdout 的读指针二者相等，成立）→ 进入 `__uflow`；`__uflow` 检测到 `_IO_in_put_mode`（`_flags & _IO_CURRENTLY_PUTTING`，有 pending 输出时成立）→ 调 `_IO_switch_to_get_mode`；该函数第一句 `if (fp->_IO_write_ptr > fp->_IO_write_base)` 成立，于是执行 `_IO_OVERFLOW(fp, EOF)`，即通过 vtable 调 `_IO_new_file_overflow(fp, EOF)`。
- **EOF 分支直接落盘**：`_IO_new_file_overflow` 在 `ch == EOF` 时调用 `_IO_do_write(f, f->_IO_write_base, f->_IO_write_ptr - f->_IO_write_base)`；`new_do_write` 再经 `_IO_SYSWRITE` 走到 `_IO_file_write` 的 `__write(_fileno, data, n)`。实测 `_IO_2_1_stdout_` 此时 `_fileno=1`、`_flags=0xfbad2884`、`_IO_write_base=0xa11b2a0`、`_IO_write_ptr=0xa11b2cd`，最终 `write(1, 'Ret2libc...', 0x2d)`，泄露与命令输出整段刷出。
- **为什么不用其它办法**：改回 `setvbuf` 需要 4 个参数（rdx/rcx 不可控）；`fflush(stdout)` 需要先知道 libc 地址（当前恰好在等泄露，循环依赖）；手动塞满缓冲区要执行约 0x3e 次 `puts` 且依赖远端缓冲区大小（本文本地可行、远端失败）。`fgetc` 只需 1 个参数且不依赖 libc 基址。
- **前提与边界**：能控制 `rdi` 指向 `stdout` 文件结构；`fgetc@plt` 已导入或可经其它方式调用；全缓冲且确有 pending 输出（write_ptr > write_base）。若 stdout 已被关闭/重定向、缓冲区为空、或调用的是 `_IO_getc` 的 unlocked 变体且未命中 `__uflow`，则不触发刷写。

## 触发条件

- 目标程序把 stdout 设为全缓冲（`setvbuf(stdout,0,0,0)` 或默认非 tty 环境下的全缓冲）。
- 栈溢出可构造 ROP，且能解出 `stdout` 对应的 `_IO_2_1_stdout_` FILE*（ELF 内 stdout 符号/GOT 或其 copy relocation 的指针值；也可先获得 libc 基址）。
- `fgetc`（或 `getc`）的可调用入口（PLT/GOT 或 libc 地址已知）。

## 利用步骤

1. 确认缓冲模式：看 `init` 里的 `setvbuf(stdout, 0, 0, 0)`；远程非 tty 场景同样按全缓冲处理。
2. 第一次溢出：`puts@plt(puts@got)` 等把 libc 地址写进 stdout 缓冲区，链尾不要再调用会阻塞在系统调用的函数时立刻收包——先接上 `fgetc(stdout)`。
3. 用 `pop rdi; ret` 把 `rdi` 置为 stdout 的 FILE*；`mov rax,[stdout]; ...` 之类 gadget 可在只有符号地址时先解引用。
4. 调用 `fgetc@plt`，随后从 socket 读取整段输出：缓冲区中的泄露与后续内容会被 `write(1, ...)` 刷出，得到 libc 地址。
5. 第二次溢出（返回 main 或再触发）完成 `system('/bin/sh')`；若程序 vuln 只允许一次输入，则把刷缓冲与第二阶段读入安排在同一条链的后续交互中。

## PoC

```python
from pwn import *
elf = ELF('./chall')
pop_rdi = 0x40122b          # pop rdi; ret
offset  = 0x48              # 到返回地址的填充
# 若只有 stdout 符号地址（copy relocation），先解引用取 FILE*：
# stdout_file = elf.symbols['stdout']      # 变量地址，内容才是 FILE*
# 有 libc 基址时也可直接用 libc.symbols['_IO_2_1_stdout_']

payload  = flat(b'A' * offset)
payload += flat(pop_rdi, elf.got['puts'], elf.plt['puts'])   # 泄露进 stdout 缓冲
stdout_file = 0xdeadbeef    # 占位：stdout 的 FILE*（解引用 copy relocation 或用 libc._IO_2_1_stdout_）
payload += flat(pop_rdi, stdout_file, elf.plt['fgetc'])      # 刷缓冲
p.send(payload)
leak = u64(p.recv(6).ljust(8, b'\x00'))
```

说明：glibc 路径与寄存器状态按文章 gdb 调试还原（`__uflow+321` call `[_IO_2_1_stdout_->vtable+0x18]`、`_IO_do_write+173` call `_IO_file_write`、`_IO_file_write+40` call `write`）；stdout FILE* 的取得方式取决于 ELF 的 stdout 符号形态，标注处需按附件调整。未在本机复跑。

## 变体与关联

- 塞满缓冲区：连续执行约 0x3e 次 `puts` 把 4096 字节缓冲写满迫使 flush——依赖远端缓冲区大小，本文远端失败。
- `fflush(stdout)`：语义最直接，但需要 libc 基址（可先用其它泄露手段获得）。
- 相关：[[binary-pwn-stack-close-stdout-blind-ret2libc-fd-restore]]（stdout 被关闭的相反场景：先恢复 fd 再回显）、[[binary-pwn-stack-ret2libc-32bit-got-leak-libc-version-second-stage]]（GOT 泄露基础链）、[[binary-pwn-stack-ret2gets-stdfile-lock-tls-leak]]（FILE 结构与锁机制相关）。
- 边界：musl/不同 glibc 版本的 `__uflow`/`_IO_switch_to_get_mode` 实现差异需重新确认；`fgetc` 参数不是 FILE* 时会崩溃。

## 检测与防御

- 本题为 CTF/漏洞利用场景；对防御方：不要把 stdout 设为全缓冲来“阻止泄露”，只要攻击者能调用任意一个会触碰缓冲区的 libc 函数（fgetc/fread/fflush 等）就能刷出缓冲；泄露防护应依赖 ASLR+无任意读原语，而不是输出缓冲策略。
- 检测：二进制出现 `setvbuf(stdout,0,0,0)` 且存在可多阶段的栈溢出/ROP 原语时，评估泄露链是否可通过 fgetc/fflush 完成；运行时监控异常 `write(1,...)` 大段输出与 ROP 行为。
