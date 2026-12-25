---
id: ctf-forensics-volatility-deleted-lkm-heap-recovery
title: Volatility 发现 sys_read hook 后从 sftp-server 进程堆恢复已删除内核模块：linux_proc_maps + linux_dump_map 挖出 .ko 复现加载
type: scenario
domain: ctf
path: ctf/forensics
technique: volatility-deleted-lkm-process-heap-recovery
tags:
- ctf
- forensics
- volatility2
- linux
- rootkit
- kernel-module
- heap-dump
- memory
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1264
  verified_at: '2026-12-14T18:35:17+08:00'
  notes: 已对照原文核对：linux_check_syscall 发现 sys_read hook、linux_enumerate_files 找到 dddd-*.ko 与 douyinko.ko、已删除模块 linux_find_file/moddump 不可用、linux_pslist 找 sftp-server、linux_proc_maps+linux_dump_map 从堆 carve ELF、4.4.0-131 Ubuntu16.04 insmod 复现、创建 emm....Can you find flag? 文件并读取均与原文一致；未给版本，已 clear
url: /docs/ctf/forensics/ctf-forensics-volatility-deleted-lkm-heap-recovery/
draft: false
kb_aliases:
- 已删除内核模块恢复
- sys_read hook 排查
- 进程堆 dump 内核模块
- linux_dump_map 挖 .ko
- rootkit 模块内存取证
---

## 一句话结论

Linux 内存镜像中 `linux_check_syscall` 显示 `sys_read` 被 hook，`linux_enumerate_files` 找到可疑内核模块但其中一个已被删除（无 inode，`linux_find_file`/`linux_moddump` 都拿不到）；此时转向 `linux_pslist` 找到读取过该模块的 `sftp-server` 进程，用 `linux_proc_maps` 定位堆地址、`linux_dump_map` 把堆 dump 出来，即可从进程内存中 carve 出已删除模块的完整 ELF，放到匹配内核环境 `insmod` 复现其隐藏文件行为。

## 原理

- **rootkit 迹象**：`linux_check_syscall` 把系统调用表项与内核符号的预期地址比较，`sys_read` 指向异常地址说明被 hook，通常由 LKM rootkit 实现。
- **模块文件线索**：`linux_enumerate_files` 可枚举文件系统缓存中的文件路径，找到 `/root/dddd-*.ko`、`/root/douyinko.ko` 等可疑模块；存在的模块可用 `linux_find_file` 按 inode dump。
- **已删除模块的困境**：`douyinko.ko` 已被删除，文件系统元数据/inode 不存在，`linux_find_file` 无法定位，`linux_moddump` 也卡死；但模块在被读取/加载时，其 ELF 内容可能仍缓存在某个进程的堆/页缓存中。
- **进程堆恢复**：`linux_pslist` 找到两个 `sftp-server` 进程（曾上传/读取该模块），`linux_proc_maps -p <pid>` 列出进程内存映射（堆地址范围），`linux_dump_map -p <pid> -s <addr>` 把堆区域 dump 成文件；在 dump 中按 ELF 魔数/结构 carve 出完整 `.ko`。
- **复现验证**：把 carve 出的模块按正确大小截断，在匹配内核版本（如 Ubuntu 16.04 + 4.4.0-131）的虚拟机中 `insmod` 加载；按模块预期创建文件（注意长度检查需要末尾换行/空格），再用 `cc1`/`cat`/`vim` 读取，触发模块逻辑得到隐藏内容。
- **为什么成立**：删除文件只移除目录项/inode 链接，已读入内存的数据不会立即清零；进程堆中保留的 ELF 映像足以恢复模块代码，进而离线分析/复现 rootkit 行为。

## 触发条件

- 已有 Linux 内存镜像与匹配的 Volatility2 profile。
- rootkit 以内核模块形式存在，且至少有一个模块已被删除（无法按 inode dump）。
- 有进程在模块删除前读取/加载过该模块，内存中仍残留 ELF 内容。
- 可准备与目标内核版本匹配的虚拟机进行 `insmod` 复现。

## 利用步骤

1. 用 `linux_check_syscall` 检查系统调用表，发现 `sys_read` 等被 hook。
2. `linux_enumerate_files` 枚举文件，记录可疑模块路径（如 `/root/dddd-*.ko`、`/root/douyinko.ko`）。
3. 对仍存在的模块用 `linux_find_file -i <inode> -O <out>` dump；对已删除模块，`linux_find_file` 无 inode、`linux_moddump` 可能卡死。
4. `linux_pslist` 找读取过该模块的进程（如 `sftp-server`），`linux_proc_maps -p <pid>` 查看堆地址范围。
5. `linux_dump_map -p <pid> -s <start> -O <out>` dump 堆区域；在 dump 中按 ELF 魔数 carve 出 `.ko`。
6. 按 ELF 头/段表计算正确大小截断，放入匹配内核版本的虚拟机 `insmod`。
7. 按模块行为创建/读取文件（注意长度检查），触发模块逻辑得到隐藏内容/flag。

## PoC

```bash
# 1) 发现 sys_read hook
vol.py -f ram.lime --profile=Linuxubuntu1604x64 linux_check_syscall

# 2) 枚举文件，发现可疑模块
vol.py -f ram.lime --profile=Linuxubuntu1604x64 linux_enumerate_files | grep -i ko

# 3) 已删除模块无法按 inode dump，转向进程堆
vol.py -f ram.lime --profile=Linuxubuntu1604x64 linux_pslist | grep sftp
vol.py -f ram.lime --profile=Linuxubuntu1604x64 linux_proc_maps -p 2777
vol.py -f ram.lime --profile=Linuxubuntu1604x64 linux_dump_map -p 2777 -s <heap_start> -O heap.dump

# 4) carve ELF，截断后 insmod 复现
# 创建内容为 "emm....Can you find flag? "（末尾需换行/空格满足长度检查）
# 用 cc1/cat/vim 读取该文件触发模块逻辑
```

说明：原文按上述流程从 sftp-server 堆内存恢复已删除的 `douyinko.ko`，在降级到 4.4.0-131 的 Ubuntu 16.04 中加载并读取隐藏文件；具体地址/文件名已脱敏，未复跑，confidence medium。

## 变体与关联

- 变体：已删除文件内容也可能残留在 page cache、其他进程的 mmap 区域或 swap；可对多个进程/内存区域做 carve。
- 变体：若模块仍加载在内存，可直接 `linux_lsmod` + `linux_moddump` 导出（见关联卡）；本卡针对“文件已删除且模块未加载”的场景。
- 关联：[[ctf-forensics-linux-memory-rootkit-module-lsmod-moddump]]（已加载模块的 lsmod/moddump 路线）；[[ctf-forensics-linux-memory-rc4-encrypted-file-source-key-recovery]]（同镜像其他恢复路线）；[[code-analysis-reverse-linux-lkm-prefix-file-hiding]]（模块隐藏文件的静态逆向）。
- 边界：进程已退出/内存被回收、堆中 ELF 不完整、内核版本不匹配无法 insmod 时失效。

## 检测与防御

- 检测：`linux_check_syscall`/`linux_check_modules` 发现 hook 或隐藏模块；进程堆中出现 ELF/内核模块特征；异常 `insmod` 与内核写文件行为。
- 防御：启用内核模块签名（Secure Boot、`module.sig_enforce=1`），限制 `insmod`/`rmmod` 权限；及时采集内存镜像并保留进程内存；对模块做哈希基线。
- 加固：生产内核开启 Lockdown/IMA，限制可加载模块；监控 `/proc/kallsyms` 与系统调用表完整性。
