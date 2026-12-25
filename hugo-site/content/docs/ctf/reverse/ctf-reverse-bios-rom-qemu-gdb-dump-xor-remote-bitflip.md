---
id: ctf-reverse-bios-rom-qemu-gdb-dump-xor-remote-bitflip
title: BIOS ROM 逆向与远程单比特翻转：qemu-system-i386 -bios 启动 + gdb -s -S dump 0x100000 起内存并重定位 IDA，翻 data[19] 最高位让 data[19]^data[24] 从 0xc8000 变成 0xc0000 命中内存中的 flag 串
type: scenario
domain: ctf
path: ctf/reverse
technique: bios-rom-qemu-gdb-dump-xor-range-check-remote-single-bitflip
tags:
- ctf/reverse
- bios
- rom
- qemu
- gdb
- memory-dump
- bitflip
- xor
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1414
  verified_at: '2026-12-20T08:43:54+08:00'
  notes: 已对照原文题解与调试记录核对：qemu-system-i386 -nographic -bios + -s -S、dump 0x100000-0xffffff、校验函数 (data[19]^data[24]) 区间检查、copy_str 0xc8000 为空、find 0xc0000、翻转 data[19] bit7（0xbf→0x3f）使异或 0xc8000→0xc0000、远程 194401/bit7 均与原文一致；未复跑。
url: /docs/ctf/reverse/ctf-reverse-bios-rom-qemu-gdb-dump-xor-remote-bitflip/
draft: false
kb_aliases:
- BIOS ROM 逆向
- qemu-system-i386 -bios 调试
- gdb dump 内存 0x100000 重定位
- 单比特翻转服务
- xor 地址校验 翻转位
---

## 一句话结论

附件是 BIOS ROM：`strings ./rom` 见 BIOS 字样后用 `qemu-system-i386 -nographic -bios ./rom` 运行，加 `-s -S` 让 gdb 连上；按启动打印的 `Jumping to boot code at 00100000` 在 gdb 里 `dump binary memory dump.bin 0x100000 0xffffff`，IDA 按 0x100000 重定位分析。校验函数要求 `(data[19]^data[24])` 落在 `[data[32], data[33]]` 内再 `copy_str(64, data[19]^data[24])` 并打印该地址字符串；gdb `find /w 0xa0000, 0xe0000, 0x67616c66`（"flag"）在 0xc0000 找到目标串。远程服务允许选字节 [0-262143] 与 bit [0-7] 翻转一位：翻 data[19] 的 bit7 使异或值从 0xc8000 变 0xc0000，重跑校验即打印内存中的 flag。

## 原理

- **识别与运行**：`strings ./rom` 有 BIOS 相关字样 → 附件是 BIOS ROM 镜像；`qemu-system-i386 -nographic -bios ./rom` 直接把它当 BIOS 启动；`-s -S` 在启动前停住并开 gdb stub（gdb `target remote :1234`）。
- **dump 与重定位**：启动输出 `*Jumping to boot code at 00100000(...)*` 表明 boot code 被放到 0x100000；gdb `dump binary memory dump.bin 0x100000 0xffffff` 导出该段内存；IDA 加载 dump.bin 后 rebase 到 0x100000（ROM 代码按该地址链接）。
- **校验函数逻辑**（0x10009E 附近）：
  - 先打印 "FLAG if hit confirmed:"；
  - `if ((data[19]^data[24]) < data[32] || (data[19]^data[24]) > data[33])` → 打印 "address out of scope!" 并返回；
  - 否则 `malloc(64)` 后 `copy_str(a1a, (char *)(data[19]^data[24]))`；若 `*a1a` 非空则 `print(a1a)`，否则打印 "MISSED!"。
  - 在 `0x100128`（`call copy_str`）下断，栈上第二参为 0xc8000，`x/s 0xc8000` 为空串 → 原程序永远 MISSED：`data[19]^data[24]` 的当前值落在一片空内存上。
- **目标地址**：`find /w 0xa0000, 0xe0000, 0x67616c66` 在 0xc0000 命中（小端 "flag"）→ 内存 0xc0000 处就是 flag 字符串；只要让 `data[19]^data[24] == 0xc0000` 就能被 `copy_str` 拷出并打印。
- **单比特翻转**：远程服务给出 `Enter target byte [0 - 262143]` 与 `Enter target bit [0 - 7]`，把该字节该位翻转后再执行校验。当前 `data[19]=0xef56bf92`、`data[24]=0xef5a3f92` → 异或 = 0xc8000；把 data[19] 的 0xbf 翻成 0x3f（bit7）得 `0xef563f92` → 异或 = 0xc0000（翻 data[24] 的 0x3f→0xbf 理论上也可，但远程按索引落在 data[19] 的那一字节（194401，值 0xbf）上，原文最终选项 2 成功）。

## 触发条件

- 附件为 BIOS ROM，可用 QEMU `-bios` 直接引导并以 gdb stub 调试；
- 远程服务允许对数据区某一字节的某一位做单比特翻转后重跑；
- 程序内某地址由两个数据字异或得到，并用它作字符串指针打印（翻转一位即可改指针命中目标串）。

## 利用步骤

1. `strings ./rom` 判断为 BIOS ROM；`qemu-system-i386 -nographic -bios ./rom -s -S` 启动，gdb `target remote :1234`。
2. 由启动信息 "Jumping to boot code at 00100000" 得地址基；gdb `dump binary memory dump.bin 0x100000 0xffffff`；IDA 加载 dump.bin 并 rebase 0x100000。
3. 跟校验函数：读 `data[19]^data[24]` 区间校验与 `copy_str(a1a, data[19]^data[24])`；在 0x100128 断下看到 arg2=0xc8000（空内存）→ MISSED。
4. gdb `find /w 0xa0000, 0xe0000, 0x67616c66` 得 0xc0000，`x/3s 0xc0000` 确认 flag 字符串。
5. 计算需要异或值 0xc0000：原值 0xc8000，差位为 0x8000；data[19] 的次低字节 0xbf→0x3f（bit7）即 `data[19]^data[24]=0xc0000`。
6. 向远程服务提交 target byte 194401（该字节当前 0xbf）、target bit 7，翻转后校验通过，`copy_str` 从 0xc0000 拷贝并打印 flag。

## PoC

```text
# 本地 gdb 调试要点
$ qemu-system-i386 -nographic -bios ./rom -s -S &
(gdb) target remote :1234
(gdb) dump binary memory dump.bin 0x100000 0xffffff     # IDA rebase 0x100000
(gdb) b *0x100128
(gdb) c
(gdb) x/s 0xc8000        # ""  （当前异或值指向空内存 -> MISSED）
(gdb) find /w 0xa0000, 0xe0000, 0x67616c66              # -> 0xc0000 ("flag...")
(gdb) x/3s 0xc0000

# 远程单比特翻转
Enter target byte [0 - 262143]: 194401   # 该字节 0xbf
Enter target bit [0 - 7]: 7              # 0xbf -> 0x3f，异或变为 0xc0000
... flag 输出 ...
```

说明：PoC 按原文交互与 gdb 记录整理（地址/索引为原题环境），未在本机复跑。

## 变体与关联

- [[code-analysis-reverse-firmware-uefi-bios-efi-embedded-pe-xor-key-dump]]：UEFI BIOS 镜像内嵌加密 PE 提取，同属 BIOS 固件逆向。
- [[ctf-reverse-blackbox-bitflip-permutation-mapping-recovery]]：另一类"逐比特翻转黑盒服务"恢复映射。
- [[binary-pwn-kernel-linux-qemu-gdb-null-deref-stack-overflow-ret2usr-demo]]：qemu + gdb 远程调试内核/固件环境。
- 变体：翻转目标若不在可提交范围可改翻另一操作数（data[24]）；找不到 "flag" 串可搜 `flag{` 全字节串或扫可打印长串；若 `copy_str` 长度限制/过滤，可改指向下一个满足区间的串。

## 检测与防御

- **出题侧**：不要暴露可任意改数据区比特的远程原语；若保留，限制可翻转区/校验地址区间并避免把数据 xor 直接当指针打印；flag 不放能被指针指向的线性内存区。
- **分析侧**：BIOS ROM 题优先 `qemu -bios` + gdb dump 重定位；小端 dword 的异或地址差往往只差一个字节的某一位，找目标串地址后反推要翻的位。
- **边界**：原题翻转索引与内存布局相关，其他环境需重新算字节索引。
