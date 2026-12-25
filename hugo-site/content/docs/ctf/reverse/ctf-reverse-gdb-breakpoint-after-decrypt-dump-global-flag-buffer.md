---
id: ctf-reverse-gdb-breakpoint-after-decrypt-dump-global-flag-buffer
title: GDB 在解密函数返回后的指令下断点，直接读全局 flag_buf 中的明文（无需逆算法）
type: scenario
domain: ctf
path: ctf/reverse
technique: gdb-breakpoint-after-decrypt-dump-global-buffer
tags:
- ctf
- reverse
- gdb
- dynamic-analysis
- breakpoint
- plaintext-dump
- linux
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1415
  verified_at: '2026-12-20T08:57:45+08:00'
  notes: 按原文核对：disassemble main 定位 call decrypt_flag(0x400786) 后 0x40090a 下断点，x (char*)flag_buf 读明文，字节与原文一致；flag 已脱敏为 FLAG{..._xxxx} 形式。原文无版本标注。
url: /docs/ctf/reverse/ctf-reverse-gdb-breakpoint-after-decrypt-dump-global-flag-buffer/
draft: false
kb_aliases:
- gdb 断点读明文
- 解密函数后下断点
- x/s flag_buf
- gdb 动态调试取 flag
- decrypt_flag 断点
- 内存中明文 flag
---

## 一句话结论

程序启动后调用解密函数（如 `decrypt_flag`）把 flag 解密到全局缓冲区，再打印提示；用 `gdb` 打开程序，`disassemble main` 找到 `call decrypt_flag` 之后的那条指令地址（如 `0x40090a`），`b *0x40090a` 下断点并 `run`，程序解完密停在断点时用 `x (char *)flag_buf` 或 `x/s` 即可直接读出内存中的明文 flag，完全不必逆出加解密算法。

## 原理

- **程序运行时必有明文**：无论静态存储的是加密/编码/分片数据，只要程序需要用到明文（打印、比较），执行到该点后内存中一定存在解密后的字符串。
- **断点选在解密之后**：从 `disassemble main` 可看到 `call 0x400786 <decrypt_flag>`，其下一条 `mov edi, 0x400a08 / call puts` 是打印欢迎语；在 `0x40090a` 下断点（`b *0x40090a`），程序执行完 `decrypt_flag`、尚未继续前停下，此时 `flag_buf`（全局 BSS 变量）已被填充。
- **读取内存**：`x (char *)flag_buf` 按字符串显示该地址内容；也可 `p (char*)flag_buf` / `x/s 0x602260`。符号名存在（未 strip）时直接引用变量名。
- 这是动态分析（调试器）绕开静态算法逆向的通用捷径：先跑起来，在“明文已生成”的瞬间抓内存。

## 触发条件

- 可运行目标 ELF 并可用 gdb（本地或题目给附件）。
- 程序会在内存中生成明文 flag（解密到全局变量/栈/堆），且存在可下断点的时机（解密调用之后）。
- 无未被绕过的反调试/反 Ptrace（有则先 patch）；符号或反汇编足以定位 `call decrypt_flag`。

## 利用步骤

1. 用 gdb 打开程序：`gdb -q ./run`。
2. 查看 main 反汇编：`disassemble main`，找到 `call <decrypt_flag>`（例如 `0x400905`）及其后紧邻指令（`0x40090a: mov edi,0x400a08`）。
3. 在下一条指令下断点：`b *0x40090a`（注意是 `decrypt_flag` 返回后、后续打印前）。
4. `run` 运行到断点。
5. 查看全局缓冲区：`x (char *)flag_buf`（输出明文 `FLAG{...}`）；也可 `p flag_buf`。
6. 若变量名未知，可从 decrypt 函数的参数/返回值或 `info variables` 找缓冲区地址再 `x/s`。

## PoC

```text
$ gdb -q ./run
(gdb) disassemble main
   0x00000000004008f6 <+45>: mov    edi,0x4009d0
   0x00000000004008fb <+50>: call   0x400600 <puts@plt>
   0x0000000000400900 <+55>: mov    eax,0x0
   0x0000000000400905 <+60>: call   0x400786 <decrypt_flag>
   0x000000000040090a <+65>: mov    edi,0x400a08
   0x000000000040090f <+70>: call   0x400600 <puts@plt>

(gdb) b *0x40090a
Breakpoint 1 at 0x40090a
(gdb) run
Breakpoint 1, 0x000000000040090a in main ()
(gdb) x (char *)flag_buf
0x602260:   "FLAG{gDb_1s_sUp3r_u53fuL_xxxx}"
```

## 变体与关联

- gdb 黑盒逐字节爆破 [[ctf-reverse-gdb-blackbox-bytewise-plaintext-brute]]；patch 比较指令后 dump 期望值 [[ctf-reverse-patch-cmp-gdb-breakpoint-dump-matrix-expected-password]]；自解密程序 dump 栈 [[ctf-reverse-ptrace-traceme-patch-stack-selfdecrypt-dump]]。
- 变体：无符号时按字符串引用/全局变量地址；明文只在栈上时在解密函数 `ret` 处 `x/40cb $rsp` 或 `finish` 后查看；带反调试先 `patch` 跳转或 `set follow-fork-mode`。
- 边界：程序校验时才按需解密且用后清零、或分段解密逐字节比较时，本方法只能拿到部分/需停多次断点；加壳/反调试需先处理。

## 检测与防御

- 出题/开发：避免在内存中长期保存完整明文（分片、用后清零、校验即释放）；启用反调试（ptrace 检测、`PR_SET_DUMPABLE` 等）提高动态分析门槛——但都可被 patch 绕过，降低题解难度并非可靠防护。
- 检测：对目标进程的 ptrace attach/断点（软件断点会改代码页 0xCC）可被发现；调试符号/未 strip 二进制更容易被定位。
