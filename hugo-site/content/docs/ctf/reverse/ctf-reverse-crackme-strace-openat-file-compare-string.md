---
id: ctf-reverse-crackme-strace-openat-file-compare-string
title: Strace 系统调用跟踪定位文件型 CrackMe：openat 报错回显所需文件名、read 后紧跟拒绝分支，再到 radare 找比较串 scrambled egg 42 填进文件通过
type: scenario
domain: ctf
path: ctf/reverse
technique: crackme-strace-openat-file-compare-string
tags:
- ctf
- reverse
- crackme
- strace
- syscall-trace
- dynamic-analysis
- file-io
- radare2
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1449
  verified_at: '2026-12-21T01:56:46+08:00'
  notes: 已对照原文 crackme06 小节核对：strace 首跑 openat('test')=-1 ENOENT 并 PANIC 退出、建文件后 openat=3/read 13 字节/Access denied.、radare 找到比较串 scrambled egg 42 写进文件通过，均与原文一致（原文命令为 strace ./crackme06.64 test，卡内规范为 crackme）；dedup 除自身外 top 候选全为 new（EDR syscall TOCTOU/UPX shellcode/LD_PRELOAD memcmp hook 等），dedup_review 成立；原文无受影响版本；未实机复现。
url: /docs/ctf/reverse/ctf-reverse-crackme-strace-openat-file-compare-string/
draft: false
kb_aliases:
- strace 定位 crackme 文件输入
- strace openat 找文件名
- 文件型 crackme 动态分析
- strace read 比较串
- 动态分析 strace crackme
---

## 一句话结论

CrackMe 不读 stdin 而读某个文件时，先用 `strace` 看系统调用就能快速定位：`openat(AT_FDCWD, "<名字>", O_RDONLY) = -1 ENOENT` 直接暴露所需文件名，建文件后再看到 `read` → 打印 `Access denied.` 说明是「读文件 → 比较」型；回到 radare 静态找到与读入字节比较的串（本例 `scrambled egg 42`），把文件内容写成它即通过。

## 原理

- `strace` 打印程序运行时的每个系统调用，能把文件 I/O、网络连接等行为单独分离出来看，是定位「目标从哪读输入、干了什么」的最快手段。
- 第一次跑 `strace ./crackme test`：`openat(AT_FDCWD, "test", O_RDONLY) = -1 ENOENT`，程序随即写 `PANIC! Aborting due to: No such file or directory` 并 `exit_group(-1)`——说明它要打开名为 `test` 的文件。
- 建 `test` 写点内容再跑：`openat(...) = 3` → `fstat` → `read(3, "some content\n", 4096) = 13` → 再 `read` 返回 0（EOF）→ `write(1, "Access denied.\n")`——即读文件内容后进行校验。
- 再用 radare 看读入缓冲的交叉引用：发现它随后与字符串 `scrambled egg 42` 比较；把该串写进文件即可通过。
- 为什么快：不依赖先读懂整个校验算法——系统调用序列先暴露「输入载体（文件）」，把分析范围缩到 `read` 之后的那段比较。

## 触发条件

- CrackMe 需要外部输入且可能来自文件/网络/环境（`openat`/`read`/`connect` 等）；
- 运行环境有 `strace`（或 ltrace）且允许 ptrace；
- 静态分析可找到读入缓冲的比较引用。

## 利用步骤

1. `strace ./crackme <任意参数>`，看 `openat` 等调用：若 `ENOENT`，报错里往往带出它期望的文件名（本例 `test`）。
2. 按名字创建文件并写入任意内容，再跑 `strace`：看到 `openat` 成功、`read` 的内容与随后 `write` 的错误提示（如 `Access denied.`）。
3. 在 radare2 里对读入缓冲做交叉引用，找与它比较的常量/字符串（本例 `scrambled egg 42`）。
4. 把该串写进文件（注意原文实现的换行/长度细节），重跑即可通过。
5. 不用 strace 也可以纯静态跟读，但更慢；动态分析适合快速锁定关键部分。

## PoC

```text
# 1) 先跑一次，看 openat 失败暴露的文件名
$ strace ./crackme test
...
openat(AT_FDCWD, "test", O_RDONLY)      = -1 ENOENT (No such file or directory)
write(3, "PANIC! Aborting due to: No such "..., 50) = 50
exit_group(-1)                          = ?

# 2) 建文件再跑：读文件 → 拒绝
$ echo "some content" > test && strace ./crackme test
openat(AT_FDCWD, "test", O_RDONLY)      = 3
fstat(3, {st_mode=S_IFREG|0664, st_size=13, ...}) = 0
read(3, "some content\n", 4096)         = 13
read(3, "", 4096)                       = 0
write(1, "Access denied.\n", 15)        = 15

# 3) radare 找读入缓冲的比较串，然后：
$ printf 'scrambled egg 42' > test && ./crackme test
```

## 变体与关联

- 变体：`ltrace` 看库调用（`strcmp`/`memcmp` 的参数直接给出比较双方）；`strace -e trace=file,read,write` 只看 I/O。
- 变体：输入来自网络（`connect`/`sendto`）、环境变量（`getenv`）或 `argv` 时同理，先看 syscall 定载体。
- 边界：静态链接程序 syscall 仍可见；若程序对文件内容做变换后再比，strace 只能帮你定位读入点，仍需静态逆算法；ptrace 受限（容器 seccomp）时 strace 不可用。
- 关联：[[ctf-reverse-crackme-cpuid-vendor-string-suffix-password]]、[[ctf-reverse-crackme-localtime-tm-hour-time-window-bypass]]（同文其它练习）。

## 检测与防御

- CTF 视角：遇到「程序要读文件/参数」类 crackme，先 strace 看 openat/read 的失败与内容，再静态找比较串，比纯静态快得多。
- 软件保护视角：输入读取后尽量在内存中做变换再比较（不要直接 `strcmp` 原文）、对敏感比较用校验和/哈希；对调试工具无实质防御意义，重点是不把校验放本地。
