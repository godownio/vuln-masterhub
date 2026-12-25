---
id: binary-pwn-heap-iofile-buffer-ptr-fwrite-fread-arbitrary-rw
title: IO_FILE 缓冲指针任意读写：fwrite 把 _IO_write_base.._IO_write_ptr 当待刷缓冲泄任意内存，fread 用 _IO_buf_base.._IO_buf_end 把 stdin 读进任意地址
type: scenario
domain: binary
path: binary/pwn/heap
technique: iofile-buffer-pointer-fwrite-fread-arbitrary-rw
tags:
- pwn
- glibc
- io-file
- fsop
- arbitrary-read
- arbitrary-write
- fwrite
- fread
- buffer-pointer
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1254
  verified_at: '2026-12-14T14:50:05+08:00'
  notes: 已对照原文核对：fwrite 任意读（_fileno=1、_flags 清 0x8 置 0x800、write_base/write_ptr 指向目标、read_end=write_base）与 fread 任意写（_fileno=0、清 0x4、buf_base/buf_end 指向目标）两段样例及 64 位偏移表均与原文一致；样例在原文环境已跑通。未本机重放。
url: /docs/binary/pwn/heap/binary-pwn-heap-iofile-buffer-ptr-fwrite-fread-arbitrary-rw/
draft: false
kb_aliases:
- fwrite 任意读
- fread 任意写
- _IO_write_base 泄露
- _IO_buf_base 写入
- FILE 缓冲区攻击
- IO_FILE 任意地址读写
---

## 一句话结论

拿到 FILE 结构写能力后，不必伪造 vtable：把 `_fileno` 设为 1、清 `_IO_NO_WRITE` 并置 `_IO_CURRENTLY_PUTTING`、令 `_IO_write_base`/`_IO_write_ptr` 指向目标内存、`_IO_read_end = _IO_write_base`，再调用 `fwrite`，glibc 会把这段「待刷缓冲」原样写到 stdout，实现任意地址读；把 `_fileno` 设为 0、清 `_IO_NO_READS`、`_IO_buf_base`/`_IO_buf_end` 指向目标地址，再调用 `fread`，stdin 数据会被读进目标地址，实现任意地址写。

## 原理

- **FILE 缓冲机制**：`_IO_FILE` 是带缓冲的流，`fwrite` 在写入前检查是否有待刷数据；把 `_IO_write_base` 到 `_IO_write_ptr` 伪造为一段目标内存，`fwrite` 会认为缓冲区中已有内容，调用 `_IO_do_write` 把这 `write_ptr - write_base` 字节写到 `_fileno` 对应的 fd。
- **fwrite 任意读的设置与检查绕过**：`_flags &= ~0x8`（清 `_IO_NO_WRITE`）、`_flags |= 0x800`（置 `_IO_CURRENTLY_PUTTING`）、`_IO_write_base = 目标起始`、`_IO_write_ptr = 目标结束`、`_IO_read_end = _IO_write_base`（避免进入 seek 调整分支）、`_fileno = 1`（stdout）；随后 `fwrite(buf, 1, n, fp)` 输出的就是目标内存而不是 `buf`。
- **fread 任意写的设置**：`_flags &= ~0x4`（清 `_IO_NO_READS`）、`_IO_read_ptr = _IO_read_base = NULL`、`_IO_buf_base = 目标起始`、`_IO_buf_end = 目标结束`、`_fileno = 0`（stdin）；当 `want < _IO_buf_end - _IO_buf_base` 时 `fread` 走 `__underflow`，从 stdin SYSREAD 到 `_IO_buf_base`，即把输入写到任意地址。
- **为什么成立**：这些函数只按 FILE 字段决定「读写哪个 fd 的哪段内存」，字段全部可控时，`fwrite`/`fread` 就变成以 stdout/stdin 为通道的任意读写；且只改缓冲指针与 flags，不触碰 vtable，不受高版本 vtable 校验限制。
- **无文件操作也可用**：程序即使没有 `fopen`，`printf`/`puts`/`scanf`/`gets` 等标准流函数最终也操作 stdin/stdout 的 FILE 结构，覆写其缓冲指针同样可以任意读写。
- **64 位关键偏移**（原文表）：`_flags` 0x0、`_IO_read_ptr` 0x8、`_IO_read_end` 0x10、`_IO_read_base` 0x18、`_IO_write_base` 0x20、`_IO_write_ptr` 0x28、`_IO_write_end` 0x30、`_IO_buf_base` 0x38、`_IO_buf_end` 0x40、`_fileno` 0x70、vtable 0xd8。

## 触发条件

- 存在能改写 FILE 结构的原语（任意写、UAF、堆溢出、负索引越界等），或能控制程序使用的 `FILE *`。
- 目标 libc 的 FILE 字段偏移已知（按版本核对）。
- 进程的 fd 0/1 可用（标准输入输出未被关闭/重定向）。

## 利用步骤

1. 定位目标 FILE：stdout/stdin 符号、程序打开的 `FILE *`、或可控指针指向的伪造 FILE。
2. 任意读：按上述字段布置 flags/write_base/write_ptr/read_end/fileno=1，调用 `fwrite` 或触发 flush，把目标内存输出到 stdout（如泄露 GOT、libc 指针）。
3. 任意写：布置 flags/buf_base/buf_end/fileno=0，调用 `fread` 并发送数据，把输入写到目标地址（如改 GOT/hook/返回地址）。
4. 恢复或直接转入后续利用（one_gadget/ROP）。

## PoC

原文 fwrite 任意读样例：

```c
char *msg = "treebacker";
FILE *fp = fopen("key.txt", "rw");
fp->_flags &= ~8;                 // 清 _IO_NO_WRITE
fp->_flags |= 0x800;              // 置 _IO_CURRENTLY_PUTTING
fp->_IO_write_base = msg;         // 待刷缓冲起点 = 目标内存
fp->_IO_write_ptr = msg + 10;     // 待刷缓冲终点
fp->_IO_read_end = fp->_IO_write_base;
fp->_fileno = 1;                  // stdout
fwrite(buf, 1, 100, fp);          // 输出 msg 内容而非 buf
```

原文 fread 任意写样例：

```c
FILE *fp = fopen("key.txt", "r");
fp->_flags &= ~4;                 // 清 _IO_NO_READS
fp->_IO_buf_base = msg;           // 写入目标起始
fp->_IO_buf_end = msg + 100;
fp->_fileno = 0;                  // stdin
fread(buf, 1, 6, fp);             // stdin 数据被读进 msg
puts(msg);
```

两段均在原文环境验证输出/写入成功。

## 变体与关联

- 变体：任意读也可走 `_IO_read_ptr/_IO_read_end` 的 underflow 快速路径（`read_ptr < read_end` 时直接返回缓冲内容）；任意写可借 `_IO_buf_base` 在 `_IO_file_underflow` 中同步写指针族。
- 关联：挑战中的缓冲指针攻击 [[binary-pwn-heap-iofile-logfile-buffer-ptr-negative-index-arbitrary-rw]]（负索引改 log_file 的 `_IO_read_ptr`/`_IO_buf_base`，glibc 2.35 免 vtable）；stdout 部分覆写泄露 [[binary-pwn-heap-stdout-partial-overwrite-libc-leak]]；FSOP 伪造 vtable [[binary-pwn-heap-house-of-apple2-source-analysis-largebin-system]]。
- 边界：FILE 结构只读/字段被校验；vtable 校验不影响本手法但 RASP/完整性检查可拦；fd 0/1 不可用或带缓冲状态不符时需调整。

## 检测与防御

- 检测：FILE 结构的 `_flags`/`_fileno`/缓冲指针被改成异常值（如 `_fileno=1` 且 write_base 指向代码段/GOT）；`fwrite`/`fread` 调用前后指针族不自洽。
- 防御：修复任意写/UAF 原语；对 FILE 结构做完整性校验（如 glibc 的 `_IO_vtable_check` 不覆盖缓冲指针，需额外 RASP/CFI）；限制敏感 fd；监控异常 stdout 输出长度与来源。
