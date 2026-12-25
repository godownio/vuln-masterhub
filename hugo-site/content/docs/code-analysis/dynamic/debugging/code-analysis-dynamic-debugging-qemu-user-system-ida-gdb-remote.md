---
id: code-analysis-dynamic-debugging-qemu-user-system-ida-gdb-remote
title: QEMU 四种远程调试组合：user-mode/system-mode 分别接 IDA Remote GDB 与 gdb-multiarch
type: scenario
domain: code-analysis
path: code-analysis/dynamic/debugging
technique: qemu-user-system-remote-debug-ida-gdb
tags:
- qemu
- qemu-user
- qemu-system
- gdbserver
- gdb-multiarch
- ida
- remote-debug
- firmware
- iot
cve: []
severity: info
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V883
  verified_at: '2026-11-17T01:58:18+08:00'
  notes: 已对照原文与16张图核对：user-mode 的 qemu -g + gdb-multiarch/IDA Remote GDB 流程、attach 方式与 ss/netstat 找 PID、system-mode 的 qemu-system-arm 启动参数、scp 传 rootfs/gdbserver、chroot 后 gdbserver 监听及 Not in chroot 报 Cannot exec 的坑均与原文/图一致；四种组合划分正确。未验证点：未复跑环境；技术类卡无受影响版本；frontmatter 无 sources/source_url。
url: /docs/code-analysis/dynamic/debugging/code-analysis-dynamic-debugging-qemu-user-system-ida-gdb-remote/
draft: false
kb_aliases:
- qemu -g 1234 IDA 调试
- qemu-arm-static chroot gdbstub
- IDA Remote GDB debugger 固件
- qemu-system-arm gdbserver 调试
- gdb-multiarch attach qemu
- 固件 httpd 远程调试
---

## 一句话结论

对于 chroot 后由 `qemu-arm-static` 运行、或跑在 `qemu-system-arm` 虚拟机里的固件程序（如 httpd），可以按「user/system 模式 × IDA/GDB」组成四种远程调试组合；核心都是让 QEMU 或 gdbserver 在目标机暴露 gdbstub 端口，再用 IDA 的 Remote GDB debugger 或 `gdb-multiarch` 的 `target remote` 接入。

## 原理

- QEMU user-mode 的 `-g <port>` 会在启动时先挂起程序并监听 gdbstub，调试器 `target remote`/IDA 连上后程序才继续，因此能断在入口第一行。
- `chroot . ./qemu-arm-static -g 1234 ./bin/httpd` 让固件自带 uClibc 与路径都按固件根目录解析，调试的是真实固件二进制；qemu 与调试器都在宿主机上，端口直接连 127.0.0.1。
- IDA 的 Remote GDB debugger 本质也是 gdbstub 客户端：在 Debugger → Process options 里填 Application/Input file、Hostname 与 Port，然后 Debugger → Start process（或 attach）即可加载远端寄存器与内存视图。
- user-mode 下也可以用 qemu 直接启动程序（不带 `-g`），再用 `gdb-multiarch attach <pid>` 附加；但 attach 到的是宿主上的 qemu 进程，与 guest 寄存器语义的对应关系不如 gdbstub 直接，实际更常用的是 gdbserver/gdbstub。
- system-mode 下程序不在宿主机进程表里，必须把对应架构的 `gdbserver`（如 armhf eabi5 sysv 版本）和固件 rootfs 用 `scp` 传进虚拟机，`chroot ./squashfs-root sh` 后在虚拟机内 `gdbserver 0.0.0.0:1234 ./bin/httpd`，宿主调试器连虚拟机 IP:1234，无需 attach 宿主机进程。
- 跨架构调试前必须 `set architecture arm`（gdb-multiarch）或让 IDA 选择对应处理器；否则反汇编与寄存器解读错误。
- 固件运行时实际加载的 libc 可能与调试器本地符号不一致：可在目标机 `cat /proc/<pid>/maps`，或在 gdb 里用 vmmap 查看映射，据此校正 libc 版本与基址。

## 触发条件

- 已有可运行的 ARM 固件 rootfs（解包后 `squashfs-root`），需要在仿真环境中动态跟踪 httpd 等程序。
- 宿主机具备 root（chroot、tap 网络）、`qemu-arm-static`/`qemu-system-arm`、对应架构 `gdbserver`、`gdb-multiarch` 或 IDA；system-mode 还需可启动的 Debian armhf 内核与 qcow2 镜像。
- 宿主与 qemu-system 虚拟机网络互通（tap 桥接或端口可达）。

## 利用步骤

1. user-mode + GDB：rootfs 根目录放入 `qemu-arm-static`，`sudo chroot . ./qemu-arm-static -g 1234 ./bin/httpd` 挂起；另开终端 `gdb-multiarch -q ./bin/httpd`，`set architecture arm`、`target remote 127.0.0.1:1234`、`c`。可把这三条写进 `dbgscript`，用 `gdb-multiarch -q ./bin/httpd -x dbgscript` 一键加载。
2. user-mode + IDA：保证 qemu `-g 1234` 已挂起；IDA 加载 httpd，Debugger → Select debugger 选 Remote GDB debugger，Debugger → Process options 填 Application/Input file、Hostname 127.0.0.1、Port 1234；Start process 时选 `<attach to the process started on target>`，F9 运行后即可下断、看寄存器/栈。
3. user-mode + attach：`sudo chroot . ./qemu-arm-static ./bin/httpd` 正常启动；`netstat -pantu | grep 80` 或 `ss -tunlp` 找到 qemu 进程 PID 后 `gdb-multiarch attach <pid>`，再用 vmmap/`/proc/<pid>/maps` 确认 libc。
4. system-mode + GDB：启动 `qemu-system-arm -M vexpress-a9 -kernel vmlinuz-3.2.0-4-vexpress -initrd initrd.img-3.2.0-4-vexpress -drive if=sd,file=debian_wheezy_armhf_standard.qcow2 -append "root=/dev/mmcblk0p2 console=ttyAMA0" -net nic -net tap,ifname=tap0,script=no,downscript=no -nographic`；虚拟机内配好 IP，`scp` 传入 rootfs 与对应架构 gdbserver，`chmod +x gdbserver`，`chroot ./squashfs-root sh` 后 `./gdbserver 0.0.0.0:1234 ./bin/httpd`（不在 chroot 内会报 `Cannot exec ./bin/httpd: No such file or directory`，即解释器/库路径不对）；宿主 `gdb-multiarch` 同样 `set architecture arm` 后 `target remote <VM_IP>:1234`。
5. system-mode + IDA：gdbserver 在虚拟机内监听后，IDA Process options 的 Hostname 改为虚拟机 IP、Port 1234，其余同上。该组合在终端里退出调试不便、连接报错不易恢复，文章不推荐。
6. 验证：`target remote` 后能读到合理寄存器、`x/i $pc` 与 IDA 反汇编一致；命中在 httpd 主流程断点即环境正确。

## PoC

```bash
# user-mode：qemu gdbstub 挂起
sudo chroot ./ ./qemu-arm-static -g 1234 ./bin/httpd

# gdb 侧
gdb-multiarch -q ./bin/httpd
(gdb) set architecture arm
(gdb) target remote 127.0.0.1:1234
(gdb) c

# user-mode attach：找 qemu 进程 PID
sudo netstat -pantu | grep 80
sudo ss -tunlp | grep 80
gdb-multiarch attach <qemu_pid>

# system-mode：虚拟机内先 chroot 再起 gdbserver
chroot ./ sh
./gdbserver-7.7.1-armhf-eabi5-v1-sysv 0.0.0.0:1234 ./bin/httpd
# 宿主侧
gdb-multiarch -q ./bin/httpd
(gdb) set architecture arm
(gdb) target remote <VM_IP>:1234
```

IDA 侧：Debugger → Select debugger → Remote GDB debugger；Debugger → Process options → Hostname=目标 IP、Port=1234；Start process 选 `<attach to the process started on target>`，F9 继续。

## 变体与关联

- 变体：固件为 MIPS/MIPSel 时把 qemu-arm 换成 `qemu-mipsel-static`、gdbserver 换成 mipsel 版本，gdb 侧 `set architecture mips`。
- 变体：`-g` 也可与 qemu-system 的 `-s`（监听 1234 的 gdbstub）配合调试内核/早期启动；调试用户态程序仍以 gdbserver 更稳。
- 关联：[[code-analysis-dynamic-debugging-heterogeneous-arch-qemu-gdb-multiarch]]（qemu-user + gdb-multiarch 的跨架构通用搭建，本文 user-mode 部分与其重叠）。
- 关联：[[code-analysis-reverse-firmware-arm32-qemu-user-and-system-dual-env-boa-hosts]]（ARM32 user/system 双环境仿真与 tap 网络）。
- 关联：[[code-analysis-reverse-firmware-ruijie-ew-ex-qemu-mipsel-gdbserver-attach]]（system-mode + gdbserver attach 的实际固件案例）。

## 检测与防御

- 说明（非攻击场景）：本卡是固件分析调试环境搭建，severity 记为 info，仅用于授权测试。
- 检测（反仿真侧）：设备/程序可检查 `/proc/self/maps` 中 qemu 痕迹、非原生 CPU 特性、异常调试端口（1234、gdbserver）开放。
- 防御：分析环境网络隔离，避免把仿真设备暴露公网；设备侧关闭调试接口与未认证管理服务。
