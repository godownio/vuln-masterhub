---
id: binary-pwn-kernel-kallsyms-dump-before-kptr-restrict-leak
title: kptr_restrict 生效前落盘的 /tmp/kallsyms：世界可读符号表副本泄露内核符号运行时地址绕过 KASLR
type: scenario
domain: binary
path: binary/pwn/kernel
technique: kallsyms-dump-before-kptr-restrict-kaslr-bypass
tags:
- kernel
- pwn
- linux
- kaslr
- infoleak
- kallsyms
- kptr-restrict
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1342
  verified_at: '2026-12-17T02:40:21+08:00'
  notes: 已对照原文 init 脚本核对：先 cat /proc/kallsyms > /tmp/kallsyms 再 echo 1 > /proc/sys/kernel/kptr_restrict，普通用户可直接读取 prepare_kernel_cred 与 commit_creds 地址，与原文描述一致；与 sys-kernel-notes 泄露面不同，dedup_review 成立；未在本机复跑
url: /docs/binary/pwn/kernel/binary-pwn-kernel-kallsyms-dump-before-kptr-restrict-leak/
draft: false
kb_aliases:
- /tmp/kallsyms
- kallsyms 落盘
- kptr_restrict 绕过
- kallsyms 泄露
- 内核符号表副本泄露
---

## 一句话结论

启动 init 脚本在 `echo 1 > /proc/sys/kernel/kptr_restrict` 收紧地址显示之前，先以 root 执行 `cat /proc/kallsyms > /tmp/kallsyms` 把完整符号表落盘；该副本留在世界可读的 `/tmp` 下不随限制生效，普通用户直接 `grep prepare_kernel_cred /tmp/kallsyms` 即可拿到含 KASLR 随机化的符号运行时地址，`kptr_restrict` 对 `/proc/kallsyms` 的保护被完全绕过。

## 原理

- **`kptr_restrict` 只作用于之后的读取**：`kptr_restrict=1` 时，非特权用户再读 `/proc/kallsyms` 只能看到被替换为 0 的地址；但它不会追溯修改已经存在的文件。init 脚本在加固前以 root 抓取的快照保留了真实地址。
- **落盘文件权限**：`cat ... > /tmp/kallsyms` 以当前 umask 创建普通文件（通常 0644），`/tmp` 对所有用户可读，所以 root 的拷贝对后续降权运行的普通用户（如 `setuidgid 2000` 的 shell）完全可读。
- **KASLR 已被包含**：kallsyms 里的地址是本次启动随机化后的**运行时绝对地址**（`prepare_kernel_cred`、`commit_creds` 等直接可用）；把运行时地址减去 vmlinux 中同符号的静态地址即得 KASLR 偏移，可统一换算所有 gadget/数据符号。
- **为什么是有效泄露**：内核地址空间随机化（KASLR）和 `kptr_restrict` 的防护前提是攻击者拿不到符号地址；一个加固顺序错误（先落盘、后限制）就把 KASLR 与符号定位这一环整体消解，后续只需栈溢出/任意写漏洞即可完成提权。

## 触发条件

- 内核启动脚本/容器 init 在设置 `kptr_restrict` 之前把 `/proc/kallsyms`（或等价符号信息）拷贝到攻击者可读的路径，且之后未删除或未收紧权限。
- 攻击者以低权限用户在系统内可读该副本（世界可读，或同目录可读）。
- 攻击者持有目标内核的 vmlinux 或已知符号偏移，用于由运行时地址换算 KASLR 偏移与其它 gadget 地址（仅用文件内符号本身则无需 vmlinux）。

## 利用步骤

1. 检查 init 脚本或可疑落盘路径（如 `/tmp/kallsyms`、`/tmp/*.sym`），确认其中符号地址非 0。
2. `grep -E ' (prepare_kernel_cred|commit_creds|native_write_cr4|swapgs_restore_regs_and_return_to_usermode)$' /tmp/kallsyms` 取得关键符号运行时地址。
3. 用 `运行时地址 − vmlinux 静态地址` 得到 KASLR 偏移；对 vmlinux 中找到的 ROP gadget 统一加该偏移。
4. 进入后续栈溢出/任意写利用，用上述地址完成 `commit_creds(prepare_kernel_cred(0))` 或提权链。

## PoC

```bash
# init 脚本中（root，加固之前）：
#   cat /proc/kallsyms > /tmp/kallsyms
#   echo 1 > /proc/sys/kernel/kptr_restrict
# 之后普通用户：
grep -E ' (prepare_kernel_cred|commit_creds)$' /tmp/kallsyms
# => ffffffff81xxxxxx t prepare_kernel_cred / T commit_creds（运行时地址，含 KASLR）
# KASLR 偏移 = 运行时地址 - vmlinux 静态地址
```

说明：原文实测 `/tmp/kallsyms` 里直接可读到 `prepare_kernel_cred`、`commit_creds` 地址（无需 root）；未在本机复跑整套环境。

## 变体与关联

- **变体**：`kptr_restrict=0` 时直接读 `/proc/kallsyms`（无需副本）；`dmesg_restrict=0` 时 `printk("%px", ...)` 泄露；`/sys/kernel/notes`（[[binary-pwn-kernel-sys-kernel-notes-kaslr-leak]]）；`/sys/module/*/sections/*`；`/proc/kcore`；启动日志/串口日志里的 `%px` 地址；固件/initramfs 中残留的符号表文件。
- **关联**：[[binary-pwn-kernel-core-stack-overflow-rop]]（该溢出的符号地址即来自落盘 kallsyms）、[[binary-pwn-kernel-ioctl-maxbuffer-stack-read-leak-rop-commit-creds]]（另一类 KASLR 泄露途径：栈越界读返回地址）。
- **边界**：若启动脚本先设 `kptr_restrict=2` 再读取，或副本被 `chmod 600`/写入 root-only 目录/使用后删除，则本泄露不成立；`kptr_restrict=2` 对所有人隐藏地址。

## 检测与防御

- **修复加固顺序**：在无任何地址泄露前先设置 `sysctl kernel.kptr_restrict=2`、`kernel.dmesg_restrict=1`；避免在加固步骤之前以 root 生成任何包含地址的文件。
- **落盘管控**：必须生成符号快照时写到 root-only 目录并 `chmod 600`，用后即删；避免在 `/tmp` 等世界可读目录存放内核符号信息。
- **检测**：审计启动脚本中的 `kallsyms` 落盘与 `kptr_restrict` 设置顺序；监控低权限进程读取 `/tmp/kallsyms` 类文件或 `/proc/kallsyms` 并 grep 敏感符号的行为。
