---
id: code-analysis-reverse-macos-kernel-debugging-kdk-firewire-lldb-kdp
title: macOS 内核双机实时调试：KDK kernel.development + NVRAM boot-args（debug=0x8146 kdp_match_name=firewire）+ fwkdp 代理 + LLDB kdp-remote，print &(version) 符号寻址后 memory write 改 uname
type: scenario
domain: code-analysis
path: code-analysis/reverse
technique: macos-kernel-debugging-kdk-firewire-lldb-kdp
tags:
- macos
- kernel
- debugging
- lldb
- kdp
- firewire
- kdk
- boot-args
- xnu
- kaslr
- ida
- live-patch
- reverse-engineering
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1374
  verified_at: '2026-12-18T18:50:40+08:00'
  notes: 已对照原文与全部 7 张图核对：KDK 按 build 下载/安装、csrutil disable、nvram boot-args（0x8146 位表拆解）、fwkdp -v、LLDB kdp-remote localhost、print &(version) 取运行时地址后 memory write 改 uname 串；PoC 中作者昵称已替换为通用示意文本，命令结构与原文一致；非漏洞卡未设 affected_versions；dedup 仅命中本卡自身，无重复。
url: /docs/code-analysis/reverse/code-analysis-reverse-macos-kernel-debugging-kdk-firewire-lldb-kdp/
draft: false
kb_aliases:
- macOS 内核调试
- KDK
- kernel.development
- kdp_match_name=firewire
- fwkdp
- LLDB kdp-remote
- debug=0x8146
- xnu debug macros
- macOS kernel memory write uname
---

## 一句话结论

macOS 内核双机实时调试（2019 年口径）：目标机按 build 号下载对应的 Kernel Debug Kit，把 `kernel.development` 放进 `/System/Library/Kernels`、关闭 SIP、用 `nvram boot-args` 打开 KDP（`debug=0x8146 kdp_match_name=firewire fwdebug=0x40 pmuflags=1 -v`，Thunderbolt 转 FireWire 时再加 `fwkdp=0x8000`）；调试机装同一 KDK 只取符号，用 `fwkdp -v` 把 FireWire 上的 KDP 转到 localhost，再 `xcrun lldb kernel.development` + `settings set target.load-script-from-symbol-file true` + `kdp-remote localhost` 接上内核；之后可 `register read/write`、`print &(version)` 拿 KASLR 后的运行时地址并用 `memory write` 逐字节改写 `uname` 的版本串。

## 原理

- **KDP（Kernel Debugging Protocol）**：目标机内核启动时在 `debug=` 的位引导下进入可被调试态，调试器经 FireWire 等传输层用 KDP 包接管内核；`debug=0x8146` 对应 `debug.h` 位表中的 `DB_NMI_BTN_ENA(0x8000) | 0x100 | DB_ARP(0x40) | DB_NMI(0x4) | 0x2`（0x2/0x100 在 XNU-4570.41.2 的 `/osfmk/kern/debug.h` 中已标 obsolete），作用是启用调试并允许按一次电源键触发 NMI 让调试器接入；`DB_HALT 0x1 / DB_NMI 0x4 / DB_KPRT 0x8 / DB_KDB 0x10 / DB_KERN_DUMP_ON_PANIC 0x400 / DB_REBOOT_ALWAYS 0x100000` 等同表可按需组合。
- **KDK（Kernel Debug Kit）**：从 Apple Developer Downloads 按 macOS 版本 + build 号下载（`sw_vers | grep BuildVersion` 得如 `17G65` → `KDK_10.13.6_17G65`）；装后位于 `/Library/Developer/KDKs/KDK_<ver>_<build>.kdk/System/Library/Kernels/`，含 `.dSYM` 符号与 DEVELOPMENT（日常调试、带断言少优化）/DEBUG 内核。系统默认 `/System/Library/Kernels/kernel` 是 RELEASE fused 内核（Mach-O 64-bit x86_64）；把 `kernel.development` 拷到同目录即可在下次启动被选用。
- **传输与代理**：FireWire 直连最可靠；近年的 Mac 只有 Thunderbolt，用 Thunderbolt→FireWire 适配器时 `fwkdp=0x8000` 让 `ioFireWireFamily.kext::applefwohci_kdp` 使用非内置 FireWire；`fwdebug=0x40` 开 `applefwohci_kdp` 详细输出便于排错；`pmuflags=1` 关看门狗；`-v` 冗长启动。调试机上 `fwkdp -v`（FireWire KDP Tool）监听 FireWire 并把数据重定向到本机端口，所以 LLDB 里目标是 `localhost`。
- **LLDB 侧**：`xcrun lldb <KDK 的 kernel.development>` 会提示 kernel 内有调试脚本，执行 `settings set target.load-script-from-symbol-file true` 加载 `kernel.py`（`lldbmacros` / `xnu.py`，设 trap-handler 名等，输出 "xnu debug macros loaded successfully"）。`kdp-remote localhost` 连上后显示 `Kernel slid 0x... in memory`（KASLR 滑动量）——所以 **IDA 里的静态地址不能用**，要用符号求运行时地址（`print &(version)`）。
- **NMI 触发**：连接瞬间内核冻结在 `DebuggerWithContext`（SIGSTOP）；`c` 解冻后启动过程会在断点处停下（EXC_BREAKPOINT），反复 `c` 直到进桌面。之后每按一次电源键（不按住）再次触发 NMI 停住内核、LLDB 获得提示符，`c` 恢复。

## 触发条件

- 两台 Mac：被调试机（文章为 iMac 2011，High Sierra 10.13.6 17G65）+ 调试机（可为别的 macOS 版本，文章为 El Capitan 的 MacBook Pro 2009），以 FireWire 或 Thunderbolt→FireWire 适配器相连。
- 有 Apple Developer 账号可下对应 build 的 KDK；目标机可进 Recovery Mode 关 SIP；可写 NVRAM（root）并重启；有物理按键可触发 NMI（电源键）。
- 调试机需装同一 KDK（只为符号，不必改内核/设 boot-args，版本无需与目标机一致）。
- 原文的 boot-args 版面是 2018/2019 年在 High Sierra 上实测的，更早的网上教程可能已失效（写法随 macOS 版本变过）。

## 利用步骤

1. 目标机确认版本与 build：关于本机看版本号，`sw_vers | grep BuildVersion` 得 build（如 `17G65`）；到 Apple Developer Downloads 下载对应 Kernel Debug Kit（图：Kernel Debug Kit 10.13.6 build 17G65）。
2. 目标机安装 KDK pkg（先别把安装包扔垃圾桶）；到 `/Library/Developer/KDKs/KDK_10.13.6_17G65.kdk/System/Library/Kernels/` 取 `kernel.development`，复制到 `/System/Library/Kernels/`（与 RELEASE 内核并存）。
3. 目标机关 SIP：重启按住 CMD+R 进 Recovery Mode → 顶部栏 Utilities → Terminal → `csrutil disable` → 重启。
4. 目标机设 boot-args（按连线方式二选一）：
   ```bash
   # 物理 FireWire 口
   sudo nvram boot-args="debug=0x8146 kdp_match_name=firewire fwdebug=0x40 pmuflags=1 -v"
   # Thunderbolt→FireWire 适配器
   sudo nvram boot-args="debug=0x8146 kdp_match_name=firewire fwkdp=0x8000 fwdebug=0x40 pmuflags=1 -v"
   ```
5. 调试机安装同一 KDK（只取符号，不动内核、不设 boot-args）。
6. 重启目标机，等屏幕出现 `DSMOS has arrived!` 后按一次电源键（不要按住）→ 目标机显示等待调试器。
7. 调试机终端 A：`fwkdp -v`，等到 `KDP Proxy and CoreDump-Receive dual mode active. Use 'localhost' as the KDP target in gdb. Ready.`；终端 B：
   ```bash
   xcrun lldb /Library/Developer/KDKs/KDK_10.13.6_17G65.kdk/System/Library/Kernels/kernel.development
   (lldb) settings set target.load-script-from-symbol-file true
   (lldb) kdp-remote localhost
   (lldb) c
   ```
   启动途中每次停下就 `c`，直到进入桌面。
8. 进桌面后按一次电源键触发 NMI：`register read --all`、`register write r13 0x4141414141414141`、`register read r13`；`c` 恢复。
9. 改 `uname -a`：IDA 加载 `kernel.development`（等 AU: idle）→ Strings 窗口搜 `Darwin` → 双击定位到 `_version` 常量（如 `_const:FFFFFF8000AF68F0`）→ LLDB 里 `print &(version)` 得运行时地址（如 `0xffffff802f0f68f0`）→ `x <addr>` 转储原串 → `memory write <addr> 0x.. 0x.. ...` 逐字节写入新串（不超过原串长度，不够用 0x90 NOP 填充）→ `c` → 目标机 `uname -a` 显示新串。
10. 收尾：`sudo nvram boot-args=""` → 删 `/System/Library/Kernels/kernel.development` → `sudo touch /Library/Extensions` 与 `sudo touch /System/Library/Extensions`（清 kext cache）→ 重启回到 RELEASE 内核。

## PoC

```bash
# 1) 目标机
sw_vers | grep BuildVersion                       # BuildVersion: 17G65
# 安装 KDK_10.13.6_17G65.kdk 后：
cp "/Library/Developer/KDKs/KDK_10.13.6_17G65.kdk/System/Library/Kernels/kernel.development" \
   /System/Library/Kernels/
csrutil disable                                    # 在 Recovery Mode 的 Terminal 里
sudo nvram boot-args="debug=0x8146 kdp_match_name=firewire fwdebug=0x40 pmuflags=1 -v"
# 重启 → 看到 DSMOS has arrived! → 按一次电源键

# 2) 调试机
fwkdp -v                                           # 等 Ready.，保持窗口
xcrun lldb /Library/Developer/KDKs/KDK_10.13.6_17G65.kdk/System/Library/Kernels/kernel.development
(lldb) settings set target.load-script-from-symbol-file true
(lldb) kdp-remote localhost
(lldb) c
```

```text
# 3) LLDB 里的读寄存器 / 改寄存器 / 找 version
(lldb) register read --all
(lldb) register write r13 0x4141414141414141
(lldb) print &(version)        # (const char (*)[101]) $8 = 0xffffff802f0f68f0
(lldb) x 0xffffff802f0f68f0    # 44 61 72 77 69 6e ...  "Darwin Kernel Ve"
(lldb) x 0xffffff802f0f6900    # 65 72 73 69 6f 6e ...  "rsion 17.7.0: We"
```

```text
# 4) memory write 逐字节覆盖版本串（每个字节前加 0x；文本任意、长度不超原串）
(lldb) memory write 0xffffff802f0f68f0 0x4d 0x79 0x4b 0x65 0x72 0x6e 0x65 0x6c 0x20 0x4b 0x65 0x72 0x6e 0x65 0x6c 0x20 0x56
(lldb) memory write 0xffffff802f0f6900 0x65 0x72 0x73 0x69 0x6f 0x6e 0x20 0x36 0x39 0x2e 0x30 0x30 0x20 0x57 0x65 0x65
(lldb) c
# 目标机终端：
# uname -a → Darwin <host> 17.7.0 MyKernel Kernel Version 69.00 Wee... Oct 10 23:06:14 PDT 2018; root:xnu-4570.71.13~1/DEVELOPMENT_X86_64 x86_64
```

```bash
# 5) 收尾还原
sudo nvram boot-args=""
rm /System/Library/Kernels/kernel.development
sudo touch /Library/Extensions && sudo touch /System/Library/Extensions
```

## 变体与关联

- 关联：[[code-analysis-reverse-windows-kernel-debugging-vmware-windbg]]（Windows 版双机内核调试：VMware 命名管道串口 + bcdedit + WinDbg）、[[binary-pwn-kernel-qemu-initramfs-gdb-workflow]]（Linux 内核 QEMU + GDB 工作流）。
- 变体：物理 FireWire 口与 Thunderbolt→FireWire 适配器的唯一差别是 `fwkdp=0x8000`；`debug=` 用 `debug.h` 的位表可自行增删（如加 `DB_KERN_DUMP_ON_PANIC 0x400` 触发 panic core dump）。
- 边界：需物理接触目标机（按键触发 NMI、进 Recovery 关 SIP）；`kernel.development` 带断言、仅适合实验机；调试机 KDK 版本可与目标机不同（只取符号），目标机必须下载与 build 完全匹配的 KDK，否则无法引导/符号错位；KASLR 下 IDA 的静态地址不可直接用，必须用符号（`print &(version)`）或从 `Kernel slid` 算滑移。
- 注意：改 `_version` 只改字符串显示，不改内核行为；写入不得越过原串长度，否则覆盖相邻内核数据。

## 检测与防御

- 检测：`nvram boot-args` 含 `debug=` 与 `kdp_match_name`；`csrutil status` 为 disabled；`/System/Library/Kernels/kernel.development` 存在或装了 KDK（`/Library/Developer/KDKs`）；调试机上有 `fwkdp` 常驻；启动时出现 `DSMOS has arrived!` 后停顿等待调试器。
- 防御/加固：保持 SIP 开启；限制 root 对 `nvram` 与 `/System/Library/Kernels` 的写权限；实验结束按收尾步骤清 `boot-args`、删 `kernel.development`、重置 kext cache 并重开 SIP；物理安全与 boot 固件口令防 NMI 触发。
