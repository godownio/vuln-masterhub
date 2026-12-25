---
id: code-analysis-reverse-firmware-qemu-gdbstub-runtime-patch-globals-port-table
title: QEMU gdbstub 运行时补丁路由器系统：经 12353 读固件全局指针/handler/端口表，只读校验 gate 后写 flags 与 local_ip 打通本地投递
type: scenario
domain: code-analysis
path: code-analysis/reverse/firmware
technique: qemu-gdbstub-runtime-patch-globals-port-table
tags:
- firmware
- emulation
- qemu
- gdbstub
- runtime-patch
- memory-patch
- aarch64
- routerfw
- router
- reverse
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1548
  verified_at: '2026-12-25T19:25:55+08:00'
  notes: 已对照原文及 patch 日志截图核对；globals/handlers/gate 0x5400b881/flags 0x2003c20→0x6003c20/local_ip 0x101a8c0 等日志值一致；厂商/系统名已匿名化。
url: /docs/code-analysis/reverse/firmware/code-analysis-reverse-firmware-qemu-gdbstub-runtime-patch-globals-port-table/
draft: false
kb_aliases:
- gdbstub 运行时补丁 固件
- QEMU 12353 调试口写 guest 内存
- 固件全局指针 端口表 运行时 patch
- flags 0x2003c20 改 0x6003c20
- local_ip 0x0101a8c0 192.168.1.1
- gate 0x5400b881 只读校验
- patch4325b.py 运行时补丁
---

## 一句话结论

第二层 QEMU 以 `-gdb tcp::12353` 暴露 gdbstub 后，在控制台与 LAN 初始化稳定时由脚本连 12353，读取固件自己的全局指针、handler 对象和端口表，先对 gate 做只读校验（期望 `0x5400b881`，日志 `not written`），再把 flags `0x2003c20→0x6003c20`（`0x4be3e758`）、`local_ip=0x0101a8c0`（192.168.1.1，`0x4bcbadac`）等本地投递配置写进 guest 内存（端口表 `pt=0x46d8be58` 内 `0x60000000` 表项 type=6，并打印 `mac 0x4be5a7f0 = be:d6:30:e0:9e:32`），不改只读 gate、不改磁盘二进制，让路由器系统接受本地投递，配合后续校验和修正后 Web 可访问。

## 原理

- **把 gdbstub 当内存读写通道**：QEMU `-gdb tcp::12353` 原本给 `gdb-multiarch` 调试用，协议本身支持读/写寄存器与内存、detach；脚本无需暂停太久或改文件，直接对运行中的 guest 内存读指针、改字段。
- **为什么要在运行时按指针链找**：这些是本固件启动后动态构建的全局结构——全局变量块（`eb=0x4be3e730`、`local=0x4bcbadac`、`o1=0x4bcba9a8`、`o2=0x4bcba9b0`、`pt=0x46d8be58`）、handler 对象（`0x4079e0c0`、`0x4079e1d8`）与端口表（`ent=0x60000000`，`+43=-1 type=6`）；离线 patch 地址会随加载/版本变化，运行时按固件自己的全局指针定位才稳。
- **为什么必须等初始化完成**：这些结构在启动过程中才建立，提前打补丁会把尚未初始化的结构写乱；原文在控制台/LAN 初始化稳定后才执行，脚本结束打印 `[patch] detached`。
- **写入项（见 patch.log）**：
  - `flags 0x4be3e758`：首次 `0x2003c20 → 0x6003c20`（置 bit 0x40000000），重复执行显示 `0x6003c20 -> 0x6003c20`（幂等）；
  - `local 0x4bcbadac = 0x101a8c0`：小端 `0x0101a8c0` 即 `192.168.1.1`；
  - 端口表 `pt entry 0x60000000 +43=-1 type=6`；`handler objs before: 0x0 0x0` → `handlers 0x4079e0c0 0x4079e1d8`；
  - `mac 0x4be5a7f0 = be:d6:30:e0:9e:32`（日志打印，原文未进一步说明）；
  - `neighbor ht=0x4e30a3d0 ne=0x4e30a728` / `neighbor entry not matched (skipped)`：未匹配的邻居项跳过，不强行遍历。
- **gate 只读校验**：`gate 0x40795df0 = 0x5400b881 (expect 0x5400b881, not written)`——只核对值是否为期望，不写；作为脚本是否打对了固件版本的指纹/安全阀。
- **版本绑定**：上述地址（0x4be3e730、0x4bcbadac、0x4be3e758、0x40795df0 等）只对应本文这份离线补丁后的 `sohod64_4325.bin` 与固件版本；原文明确说换固件版本不能直接复用地址，要先核对文件 sha256、ELF 加载地址与当前寄存器现场。

## 触发条件

- 已按两层 QEMU 方案启动第二层，QEMU 带 `-gdb tcp::12353`（原文为固件 rootfs 自带 `qemu-system-aarch64` 2.12.1）。
- 控制台与 LAN 初始化已稳定（`patched.log` 无早期异常），并且 rootfs 上可执行 `patch4325b.py`（原文未公开脚本源码，只给运行命令与日志）。
- 固件版本确定，gate 期望值 `0x5400b881` 等结构指纹能对上（对不上就不要写）。
- 实验环境中可连 127.0.0.1:12353（第二层 VM 内），且已备好 `gdb-multiarch` 供手工确认。

## 利用步骤

1. 第二层 QEMU 带 `-gdb tcp::12353` 启动（见两层 QEMU 卡）；`tail -f /var/log/router4325b/patched.log` 等控制台与 LAN 初始化稳定。
2. 运行运行时补丁：`python3 /opt/router4325b/patch4325b.py >>/var/log/router4325b/patch.log 2>&1`；`tail -20 /var/log/router4325b/patch.log`。
3. 逐项核对日志：`[patch] globals: eb=0x4be3e730 local=0x4bcbadac o1=0x4bcba9a8 o2=0x4bcba9b0 pt=0x46d8be58`；`pt entry 0x60000000 +43=-1 type=6`；`handler objs before: 0x0 0x0` 后 `handlers 0x4079e0c0 0x4079e1d8`；`neighbor entry not matched (skipped)`；`gate 0x40795df0 = 0x5400b881 (expect 0x5400b881, not written)`；`flags ... at 0x4be3e758`；`local 0x4bcbadac = 0x101a8c0`；`mac 0x4be5a7f0 = be:d6:30:e0:9e:32`；`[patch] detached`。
4. 若 gate 期望值或全局指针与日志不符（换版本/换二进制），停止并重新定位，不要继续写内存。
5. 重复执行一次验证幂等（flags 应为 `0x6003c20 -> 0x6003c20`）。
6. 继续启动 `fix_tx.py`（数据面校验和修正，见关联卡）后轮询 `http://192.168.1.1/weblogin.htm` 直到 200。
7. 手工检查 gdbstub：`gdb-multiarch -q` → `set architecture aarch64` → `target remote :12353` → `info registers pc` → `detach`（原文给出，仅确认寄存器现场）。

## PoC

```bash
# 前置：第二层 QEMU 命令行含 -gdb tcp::12353，且已过控制台/LAN 初始化
tail -f /var/log/router4325b/patched.log

# 1) 运行时补丁（原文脚本源码未公开）
python3 /opt/router4325b/patch4325b.py >>/var/log/router4325b/patch.log 2>&1
tail -20 /var/log/router4325b/patch.log
# 关键输出（首跑与复跑）：
# [patch] globals: eb=0x4be3e730 local=0x4bcbadac o1=0x4bcba9a8 o2=0x4bcba9b0 pt=0x46d8be58
# [patch] flags 0x2003c20 -> 0x6003c20 at 0x4be3e758    # 复跑为 0x6003c20 -> 0x6003c20
# [patch] local 0x4bcbadac = 0x101a8c0                # 小端 0x0101a8c0 = 192.168.1.1
# [patch] gate 0x40795df0 = 0x5400b881 (expect 0x5400b881, not written)
# [patch] detached

# 2) 手工确认 gdbstub
gdb-multiarch -q
(gdb) set architecture aarch64
(gdb) target remote :12353
(gdb) info registers pc
(gdb) detach
```

原文没有给出 `patch4325b.py` 源码，PoC 只能给出调用方式与日志中的字面值；该脚本是恢复/调试环境用的运行时配置补丁，不是漏洞利用 PoC。

## 变体与关联

- **关联**：[[code-analysis-reverse-firmware-two-layer-qemu-vendor-qemu-system-aarch64-emulation]]（第二层 QEMU 与 `-gdb tcp::12353`）、[[code-analysis-reverse-firmware-veth-sniff-reinject-tcp-checksum-guest-egress]]（fix_tx 数据面修正）、[[code-analysis-reverse-firmware-qemu-system-mips-tap-chroot-soreuseport-patch-dhcp6c]]（二进制分支反转 patch，让守护进程继续启动）、[[code-analysis-reverse-firmware-arm32-qemu-user-chroot-patch-br0]]（启动死循环 patch）。
- **变体**：没有 gdbstub 时可用 QEMU monitor 的 `xp`/`w` 或 `pmemsave`，或离线 patch 二进制/`LD_PRELOAD`；gdbstub 端口可用 `-gdb tcp::<port>` 或 `-s`（默认 1234）；也可在 gdb 中用断点暂停后写内存。
- **变体**：若固件没有 gate 这类指纹，至少先 dump 全局指针附近内存确认结构布局再写；写入值（flags/local_ip）随固件配置与目标网段变化。
- **边界**：地址与结构强绑定该版本（离线补丁后的 sohod64_4325.bin）；原文未说明脚本如何定位 `eb/global` 指针链（只给日志）；这是让仿真固件接受本地投递的分析手段，不涉及漏洞。

## 检测与防御

- **研究侧**：只在隔离实验 VM 中用；补丁前记录二进制 sha256；脚本必须带 gate 期望值校验，不匹配立即退出；不写只读 gate。
- **厂商侧**：gdbstub 是 QEMU 调试口，真实设备/生产环境不应开放；固件对关键配置做只读校验/指纹（如 gate）能提高盲改成本，但挡不住能读写内存的调试器；应把逐版本变化的结构布局与启动校验做的更难定位。
- **检测信号**：QEMU 命令行出现 `-gdb tcp::12353` 或 `-s`；第一层监听 12353/5562/7785；`patch.log` 出现 `flags`/`local`/`gate`/`detached`；guest 内存 flags 从 `0x2003c20` 变 `0x6003c20`、local_ip 被写 `0x0101a8c0`。
