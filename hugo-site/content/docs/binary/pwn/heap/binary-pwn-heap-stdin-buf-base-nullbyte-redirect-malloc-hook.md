---
id: binary-pwn-heap-stdin-buf-base-nullbyte-redirect-malloc-hook
title: 单字节 00 改写 stdin._IO_buf_base 低字节指向自身 _IO_buf_end 字段：扩大输入缓冲到 __malloc_hook+8 覆写 malloc_hook 接栈溢出 ROP
type: scenario
domain: binary
path: binary/pwn/heap
technique: stdin-io-buf-base-nullbyte-pointer-redirect-malloc-hook
tags:
- pwn
- heap
- glibc
- io-file
- stdin
- null-byte
- arbitrary-write
- malloc-hook
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1290
  verified_at: '2026-12-15T05:46:46+08:00'
  notes: 已对照原文及 3 张截图逐张核对：fread→_IO_file_xsgetn→__underflow→_IO_SYSREAD 流程、pwndbg print *stdin（_flags=0xfbad208b、_IO_buf_base=0x7fbaa40de943 即 stdin+131、_IO_buf_end 字段地址 0x7fbaa40de900 末字节 00）、_IO_buf_base 低字节清零后指向 _IO_buf_end 字段、_IO_buf_end 改 __malloc_hook+0x8、0x400a23 gadget 反汇编（lea rax,[rbp+name]; mov esi,0x50; mov rdi,rax; call input_data）均与原文一致；原文未给完整 exp 脚本，未独立复现。卡片文本已无比赛名（原文实践题名仅记于 staging notes）。dedup top 非自身候选为 stdin-buffer-bound-expand-bulk-write（需已有任意写）、nullbyte-stdin-buffer-expand-stdout-fsop（glibc 2.39 走 stdout FSOP/house of emma）、iofile-buffer-ptr-fwrite-fread-arbitrary-rw，均 related 不同链，保留成立。dup-scan 无涉及 pair。
url: /docs/binary/pwn/heap/binary-pwn-heap-stdin-buf-base-nullbyte-redirect-malloc-hook/
draft: false
kb_aliases:
- stdin _IO_buf_base 末字节清零
- 单字节写 stdin 指针
- _IO_buf_end 改到 malloc_hook
- 大堆块紧邻 libc 单字节 00
- IO_FILE 任意写 malloc_hook
---

## 一句话结论

只有“往 libc 写一个 0 字节”的原语时（如 0x200000 大堆块 mmap 后紧挨 libc 的越界 00 写）：把 `stdin` 里 `_IO_buf_base` 指针的低字节清 0，使其指到 stdin 结构体内存放 `_IO_buf_end` 的字段地址（glibc 2.24 下该字段地址末字节恰为 0x00）；随后 stdin 的读入会先覆盖 `_IO_buf_end`，把它改成 `__malloc_hook+0x8`，下一次 stdin 读入就一路写到 `__malloc_hook`，写入 gadget 后触发 malloc 即可栈溢出 ROP。

## 原理

- **fread/stdin 读入路径**：缓冲为空时 `fread`/`IO_getc` 最终走 `__underflow` → `_IO_SYSREAD(fp, fp->_IO_buf_base, fp->_IO_buf_end - fp->_IO_buf_base)`，即 `read(0, _IO_buf_base, 长度)`；数据写入起点由 `_IO_buf_base` 决定，长度由 `_IO_buf_end - _IO_buf_base` 决定。`IO_getc` 每读一字节 `_IO_read_ptr++`，当 `_IO_read_ptr == _IO_read_end` 时会再次 `read` 到 `_IO_buf_base`。
- **glibc 2.24 的布局巧合**：`_IO_2_1_stdin_` 的 `_IO_buf_base` 初值指向它自己的 `_shortbuf`（位于 `_IO_2_1_stdin_+131`，如 0x…e943），而结构体中“存放 `_IO_buf_end` 指针的字段”的地址末字节为 0x00（如 0x…e900）。把 `_IO_buf_base` 指针值的低字节写为 0x00，它就从“指向缓冲区”变为“指向 `_IO_buf_end` 字段自身”。
- **两级跳**：下一次 stdin 读入按 `_IO_buf_base`（现在 = `_IO_buf_end` 字段地址）写入，攻击者先把 `_IO_buf_end` 覆盖成 `__malloc_hook+0x8`；此后 `_IO_buf_end - _IO_buf_base` 变成一段指向 `__malloc_hook` 的长区间，再下一次读入的数据从该字段一路铺到 `__malloc_hook+0x8`，从而控制 `__malloc_hook`。
- **获取写 00 原语**：大尺寸分配（如 0x200000）会走 mmap 且落在 libc 附近，配合“先把 size 存 temp 变量、最后写 `\x00` 时却用 size”的越界写 0 漏洞，可在 libc 的 stdin 结构体上写一个 `\x00` 字节。
- **写入 __malloc_hook 的值**：原文环境 one_gadget 不可用，改为写入程序里一个可造成栈溢出的 gadget（如 `lea rax,[rbp+name]; mov esi,0x50; mov rdi,rax; call input_data`），触发 malloc 时读 0x50 字节到栈上 name，形成栈溢出 ROP。

## 触发条件

- 存在“单字节 0x00 写到 libc 区域”的原语（大块 mmap 紧邻 libc + off-by-one 写 0 / 类似）；
- 目标 glibc 版本中 `stdin._IO_buf_base` 的初值低字节与 `_IO_buf_end` 字段地址的低字节恰好可借 00 对齐（原文为 glibc 2.24，需按版本核对字段偏移/布局）；
- 之后程序还会从 stdin 读取数据；存在可被 malloc 触发的后续利用（如 __malloc_hook）。

## 利用步骤

1. 泄漏 libc 地址（原文先有未初始化 name 输出泄漏）。
2. 申请 0x200000 大堆块使其 mmap 紧邻 libc，再用越界写 0 在 stdin 结构体上用 `\x00` 清掉 `_IO_buf_base` 指针低字节。
3. 发送数据覆盖 `_IO_buf_end` 字段为 `__malloc_hook + 0x8`。
4. 再次从 stdin 读入，把 `__malloc_hook` 覆盖成栈溢出 gadget 地址（原文为 0x400a23）。
5. 触发 malloc（如 malloc 分配）跳到该 gadget：读 0x50 字节到栈上 name 造成溢出，接 ROP 拿 shell。

## PoC

无完整可执行 PoC（原文给出利用思路、gadget 反汇编与 pwndbg 结构体截图）：

```text
# 关键条件（按原文 glibc 2.24）
# stdin._IO_buf_base 值低字节清零 => 指向 _IO_buf_end 字段地址
stdin._IO_buf_base &= ~0xff        # 单字节 0x00 写入地址
# 第一次 stdin 读入: 覆盖 _IO_buf_end
stdin._IO_buf_end  = __malloc_hook + 8
# 第二次 stdin 读入: 数据写到 __malloc_hook
__malloc_hook = 0x400a23   # lea rax,[rbp+name]; mov esi,0x50; mov rdi,rax; call input_data
```

## 变体与关联

- 变体：若只有任意 8 字节写，可参考 [[binary-pwn-heap-stdin-buffer-bound-expand-bulk-write]]（直接改 `_IO_buf_end` 扩大缓冲区）。
- 关联：[[binary-pwn-heap-iofile-buffer-ptr-fwrite-fread-arbitrary-rw]]（fread/fwrite 缓冲指针任意读写的通用条件）；[[binary-pwn-heap-nullbyte-stdin-buffer-expand-stdout-fsop]]（另一 glibc 版本下 `_IO_buf_base` 末字节清零后改 stdout FSOP 的变体）。
- 相关技巧：大块 mmap 紧邻 libc 的布局见 [[binary-pwn-heap-mmap-near-libc-size-snapshot-stdout-leak-exit-hook]]。

## 检测与防御

- 检测：`_IO_2_1_stdin_` 的 `_IO_buf_base`/`_IO_buf_end` 被改成 libc 内其他字段或 hook 附近地址；异常的 `__malloc_hook` 写入。
- 防御：修复越界写 0 原语；大分配加 guard page；不确定的回调/钩子机制（如 __malloc_hook 已在新 glibc 移除）；对关键的 libc 结构做完整性校验或使用 RELRO/CFI。
