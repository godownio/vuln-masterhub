---
id: code-analysis-reverse-firmware-two-layer-qemu-vendor-qemu-system-aarch64-emulation
title: 两层 QEMU 固件仿真：Debian ARM64 里用固件 rootfs 自带 qemu-system-aarch64 跑路由器系统，-dtb 虚名触发内部 FDT、-icount shift=auto 与 -device loader 注入 fw 参数、ivshmem 与 chroot recvCmd
type: scenario
domain: code-analysis
path: code-analysis/reverse/firmware
technique: two-layer-qemu-vendor-qemu-system-aarch64-emulation
tags:
- firmware
- emulation
- qemu
- qemu-system-aarch64
- aarch64
- dtb
- icount
- ivshmem
- virtio-serial
- chroot
- router
- iot
- reverse
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1548
  verified_at: '2026-12-25T19:25:51+08:00'
  notes: 已对照原文及截图核对；两层 QEMU 参数、18 条 loader 地址、recvCmd Command List、端口与日志值一致；厂商/型号已匿名化；已修正系统盘描述为根分区 11G 已用 1.5G（原写 15G+ 与 df 截图不符）。
url: /docs/code-analysis/reverse/firmware/code-analysis-reverse-firmware-two-layer-qemu-vendor-qemu-system-aarch64-emulation/
draft: false
kb_aliases:
- 两层 QEMU 固件仿真
- 某企业级路由器固件仿真
- 固件 rootfs 自带 qemu-system-aarch64
- -dtb 虚名内部 FDT
- -icount shift=auto 嵌套 TCG
- -device loader 注入 fw 参数
- routerivshmem 共享内存
- chroot recvCmd serial FIFO
- 路由器系统仿真 Dashboard
---

## 一句话结论

单层在 x86 宿主用 `qemu-system-aarch64` 直跑固件 `sohod64.bin` 串口输出很少、无法判断走到哪一步；改为两层：第一层 Debian ARM64 虚拟机（SSH 可达，先验 aarch64/内存/磁盘），第二层在其内用固件 rootfs 自带的 `ld-linux-aarch64.so.1` 加载同一 rootfs 的 `qemu-system-aarch64`（2.12.1），以 `-kernel sohod64_4325.bin -dtb notexist`（故意给不存在的文件名，逼 QEMU 生成并重定位内部 FDT，日志 `modified dtb addr from 0x48000000->0x5ff00000`）、`-icount shift=auto`（嵌套 TCG 下防 idle/timer 饿死）、`-device loader` 把固件参数注入固定物理地址，再配 `routerivshmem` 16MB 共享内存、chroot 的 `recvCmd` + `serial0/serial1` FIFO 与 tap/veth 网络，才能完整启动路由器系统并从 `http://192.168.1.1/weblogin.htm` 登录到 Dashboard。

## 原理

- **为什么要两层**：单层直接在 x86 Kali 用 `qemu-system-aarch64` 启 `sohod64.bin` 时串口信息很少，根本无法判断系统走到了哪一步；两层后第一层（Debian ARM64）先确认网络/内存/磁盘正常并稳定 SSH，第二层再运行，每层出问题可单独查日志与进程。
- **为什么用固件自带的 QEMU**：第二层用 rootfs 内的 `usr/bin/qemu-system-aarch64`（原文 `--version` 为 `QEMU emulator version 2.12.1`），需用 rootfs 的 `lib64/ld-linux-aarch64.so.1 --library-path <rootfs>/lib64:<rootfs>/lib:<rootfs>/usr/lib` 启动；先只跑 `--version` 验证 loader/库/ROM 路径，再启动固件（原文未深入解释为何必须自带版本，属于经验做法）。
- **`-dtb notexist` 虚名机制**：`notexist` 不是真实 DTB 文件，故意让厂商 QEMU 找不到外部文件，由它自己生成并重定位 FDT（关键日志 `modified dtb addr from 0x48000000->0x5ff00000`）。直接传展开的 DTB 因大小/内容不符合固件预期失败；完全不传 `-dtb` 则在启动早期停住。
- **`-icount shift=auto`**：两层都是 TCG 时普通启动会让 idle/timer 任务得不到正常调度（日志反复打印任务信息）；`shift=auto` 提供虚拟时钟，避免嵌套 TCG 下 idle 饿死。原文提示该版本不要自行再拼定时参数。
- **fw 参数与 `-device loader`**：路由器系统启动会读固件目录的一批短文件（`platform`=`x86`、`enable_kvm`=`xkvm`、`fw_ver`=`4.3.2.5_RC6`、`fw_release`=`1`、`tst_mode`=`0`、`err_code`=`0`、`model`=`1`、`memsize`=`1`、`env_test`=`0`、`devrand` 8 字节随机、`magic_file`、`routercert_def.cfg`、`gci_magic`=`kyrofang`、`gci_exp_flag`=`0#`、`gci_exp_file`=`19831026`、`routerf2.cfg` 12 字节、`uffs.img` 16MB 占位）。QEMU 用 `-device loader,file=<fw 文件>,addr=<固定物理地址>` 把这些文件内容直接写进 guest 物理内存（如 fw_ver→0x25ffac、fw_release→0x25ffab、model→0x25ff69、memsize→0x25ff67、devrand→0x25ff70、magic_file→0x260000/0x1E0000、gci_magic→0x4de0000、gci_exp_flag→0x55e0000、gci_exp_file→0x55e0010、routerf2.cfg→0x200000、routercert_def.cfg→0x860000、uffs.img→0x00be0000 等）。**`printf` 写这些参数不能带换行**，否则内容长度不对。
- **共享内存 `routerivshmem`**：固件侧 `usr/bin/routerivshmem` 建 `/dev/shm/ivshmem`（16,777,216 字节），QEMU 侧用 `-object memory-backend-file,size=16777216,share=on,mem-path=/dev/shm/ivshmem,id=hostmem -device ivshmem-plain,memdev=hostmem` 与固件共享；重跑前必须删旧 shm 与残留进程。
- **`recvCmd` 与串口 FIFO**：`firmware/recvCmd` 是厂商命令接收程序，需 `chroot` 进 rootfs 运行（`/dev`、`/proc` bind mount，`tmp`、`var/log/routerfw`、`firmware` 目录，`serial0`/`serial1` 两个 FIFO chmod 666）；QEMU 用两组 `virtio-serial-pci` + `-chardev pipe,id=chN,path=.../firmware/serialN` + `virtserialport,name=serialN` 对接。启动后出现父子两进程属正常（不要杀其中一个）；日志打印其 Command List 白名单（reboot fw_upload gci_exp quit set_linux_time setportspeed update_ps backup_soho setadminpass f2 set_board_info halt usbcmd uffsave cfg_restore ftpserv debug_cfgexp setlinuxip set_linux_timezone2 set_lan_wired8021x）。
- **网络拓扑**：第一层建 `br-lan4325b`（`192.168.1.3/24`）给二层 LAN；10 个 tap `qemu4325b-{lan,wan1..wan8,ctrl}` 对应 10 个 `virtio-net-pci`（MAC `00:1d:aa:39:25:01..0a`，tx/rx_queue_size=512）；另建 veth 对 `pkopeer4325b`/`pkoport4325b`（`pkoport4325b` 入桥、两端 up）供 fix_tx 注入；`sysctl -qw net.ipv4.conf.all.rp_filter=0`。
- **离线补丁 `patch_4325.py`**：原始 `sohod64.bin` 保留为 `sohod64_4325_orig.bin`，补丁生成 `sohod64_4325.bin`（41,051,852 字节，改 7 段共 42 字节，只用于适配本地 QEMU 实验，不是厂商修复也不是漏洞补丁），两份都记录 sha256。
- **离线补丁后还有两段运行时修复**：控制台稳定后跑 `patch4325b.py`（经 gdbstub 12353 写 guest 内存）与 `fix_tx.py`（veth 嗅探重算校验和），否则 Web 不通（详见关联卡）。
- **Web 与调试口**：没有额外手工 httpd，Web 随路由器系统初始化；等 `/weblogin.htm` 返回 200（首次 000，第二次 200），响应 `HTTP/1.0 200 OK`、`Content-Length: 12921`，登录表单 `POST /goform/wlogin`。调试入口：`12353` QEMU gdbstub、`5562` 路由器系统 控制台（`chardev socket` + logfile `patched.log`）、`7785` QEMU monitor（telnet）。

## 触发条件

- 已有固件解包后的 ARM64 rootfs（含 `firmware/vqemu/sohod64.bin`、`usr/bin/qemu-system-aarch64`、`usr/bin/routerivshmem`、`firmware/recvCmd`、`usr/share/qemu` ROM 目录）。
- 第一层为可 SSH、有足够内存/磁盘的 Debian ARM64 虚拟机（原文 `aarch64`、内存 3922 MB、根分区 11G 已用 1.5G），且在其内有 root 权限（建桥/tap/veth、chroot、mount、sysctl）。
- 宿主有 `qemu-aarch64`、`tar`、`ssh` 等；目标固件版本（原文 4.3.2.5_RC6 / 厂商 QEMU 2.12.1）与参数文件地址、结构匹配。
- 只在本地授权实验环境使用；仿真实例不要接入生产网。

## 利用步骤

1. **第一层确认**：`ssh root@<layer1>`；`uname -m`（aarch64）、`free -m`、`df -h`，资源足够再继续，第一层未稳定 SSH 前不要调第二层。
2. **准备 fw 参数**：从 rootfs 的 `firmware/` 复制 `magic_file`、`routercert_def.cfg`；用 `printf`（不加换行）写 `platform`/`enable_kvm`/`fw_ver`/`fw_release`/`tst_mode`/`err_code`/`model`/`memsize`/`env_test`/`gci_magic`/`gci_exp_flag`/`gci_exp_file`，`head -c8 /dev/urandom` 写 `devrand`，`printf '\x00\x00\x1d\xaa\x39\x25\x01\x00\x00\x00\x00\x00'` 写 `routerf2.cfg`，`truncate -s 16777216` 建 `uffs.img`。
3. **离线补丁**：`cp sohod64.bin sohod64_4325_orig.bin`；`python3 patch_4325.py sohod64_4325_orig.bin sohod64_4325.bin`；`sha256sum` 记录两份哈希（原文改 7 段/42 字节）。
4. **部署到第一层**：组装 `deploy-full`（`rootfs`、`fw`、两个 sohod 文件、`patch4325b.py`、`fix_tx.py`），`tar -C deploy-full -cf - . | ssh root@<layer1> 'mkdir -p /opt/router4325b && tar -C /opt/router4325b -xf -'`。
5. **验证厂商 QEMU**：在第一层用 `ld-linux-aarch64.so.1 --library-path <rootfs>/lib64:<rootfs>/lib:<rootfs>/usr/lib <rootfs>/usr/bin/qemu-system-aarch64 --version` → `QEMU emulator version 2.12.1`。
6. **清理残留**：`pkill -x recvCmd`、`pkill -f .../qemu-system-aarch64`、`pkill -f .../routerivshmem`、`pkill -f .../fix_tx.py`；`umount -l rootfs/dev`、`rootfs/proc`；`ip link delete` 所有 4325b 网桥/网卡；`rm -f /dev/shm/ivshmem`。
7. **建网络**：`ip link add br-lan4325b type bridge`、`ip addr add 192.168.1.3/24 dev br-lan4325b`、up；对 `lan wan1..wan8 ctrl`：`ip tuntap add dev qemu4325b-$n mode tap`、up；`qemu4325b-lan` 入桥；`ip link add pkopeer4325b type veth peer name pkoport4325b`，`pkoport4325b` 入桥，两端 up；`sysctl -qw net.ipv4.conf.all.rp_filter=0`。
8. **启共享内存**：`rm -f /dev/shm/ivshmem`；用 rootfs loader 以 `setsid` 后台运行 `rootfs/usr/bin/routerivshmem`（日志、pid、`pgrep -af routerivshmem`）。
9. **备 chroot 与 FIFO**：建 `rootfs/{tmp,var/log/routerfw,dev,proc,firmware}`；`touch rootfs/var/log/routerfw/logpipe`；`mount --bind /dev rootfs/dev`、`mount --bind /proc rootfs/proc`；`mkfifo rootfs/firmware/serial0`、`serial1` 并 `chmod 666`。
10. **启 `recvCmd`**：`setsid chroot rootfs /firmware/recvCmd >>log 2>&1 </dev/null &`；`pgrep -x recvCmd` 应见两进程；`cat recvcmd.log` 看 Command List。
11. **启动第二层 QEMU**：用 rootfs loader 启动 `qemu-system-aarch64`：`-M virt,gic_version=3 -cpu cortex-a57 -m 672 -icount shift=auto -kernel sohod64_4325.bin -dtb notexist -L rootfs/usr/share/qemu -display none -gdb tcp::12353`；串口 `-chardev socket,id=ser0,port=5562,host=127.0.0.1,server=on,wait=off,logfile=/var/log/router4325b/patched.log,logappend=off -serial chardev:ser0`；10 组 `virtio-net-pci`+`netdev tap`；两组 `virtio-serial-pci`+`chardev pipe`+`virtserialport`；`-monitor telnet:127.0.0.1:7785,server,nowait`；18 条 `-device loader,...`；`-device nec-usb-xhci,id=usb`；`-object memory-backend-file,size=16777216,share=on,mem-path=/dev/shm/ivshmem,id=hostmem -device ivshmem-plain,memdev=hostmem`；`-pidfile /run/router4325b.pid`。
12. **看控制台**：`tail -f patched.log` 等启动日志（含 `modified dtb addr from 0x48000000->0x5ff00000`），不要只看 QEMU 进程是否存在。
13. **运行时补丁**：控制台/LAN 初始化稳定后执行 `python3 patch4325b.py >>patch.log 2>&1`（见 gdbstub 补丁卡）；再启 `fix_tx.py`（见 veth 校验和卡）。
14. **验收 Web**：循环 `curl -m5 -s -o /dev/null -w '%{http_code}' http://192.168.1.1/weblogin.htm`（首次 000、第二次 200）；`curl -v` 确认 `HTTP/1.0 200 OK`、`Content-Length: 12921`、`/goform/wlogin`；可在 Kali 用 `ssh -N -L 127.0.0.1:18080:192.168.1.1:80 root@<layer1>` 或 `ssh -N -D 1080 root@<layer1>` + Firefox SOCKS5（勾选 Proxy DNS）打开登录页并登录 Dashboard。
15. **调试口**：`ss -ltnp | grep -E '12353|5562|7785'`；`nc 127.0.0.1 5562` 看控制台；`gdb-multiarch -q` → `set architecture aarch64` → `target remote :12353` → `info registers pc` → `detach`。换固件版本不能照搬地址，先核对 sha256、ELF 加载地址与寄存器现场；Web 不通按「进程 → 控制台/补丁日志 → fix_tx 与网卡 → HTTP」顺序查。

## PoC

```bash
# ---- 第一层 VM 内（摘要，地址/值按原文 4.3.2.5_RC6）----
ip link add br-lan4325b type bridge
ip addr add 192.168.1.3/24 dev br-lan4325b && ip link set br-lan4325b up
for n in lan wan1 wan2 wan3 wan4 wan5 wan6 wan7 wan8 ctrl; do
  ip tuntap add dev qemu4325b-$n mode tap && ip link set qemu4325b-$n up
done
ip link set qemu4325b-lan master br-lan4325b
ip link add pkopeer4325b type veth peer name pkoport4325b
ip link set pkoport4325b master br-lan4325b
ip link set pkopeer4325b up && ip link set pkoport4325b up
sysctl -qw net.ipv4.conf.all.rp_filter=0

# 共享内存
rm -f /dev/shm/ivshmem
setsid "$DIR/rootfs/lib64/ld-linux-aarch64.so.1" \
  --library-path "$DIR/rootfs/lib64:$DIR/rootfs/lib:$DIR/rootfs/usr/lib" \
  "$DIR/rootfs/usr/bin/routerivshmem" >>"$LOG/routerivshmem.log" 2>&1 </dev/null &

# recvCmd 的序列 FIFO 与 chroot
mkdir -p "$DIR/rootfs/tmp" "$DIR/rootfs/var/log/routerfw" \
         "$DIR/rootfs/dev" "$DIR/rootfs/proc" "$DIR/rootfs/firmware"
chmod 1777 "$DIR/rootfs/tmp"
touch "$DIR/rootfs/var/log/routerfw/logpipe"
mount --bind /dev "$DIR/rootfs/dev"; mount --bind /proc "$DIR/rootfs/proc"
for p in serial0 serial1; do
  rm -f "$DIR/rootfs/firmware/$p"; mkfifo "$DIR/rootfs/firmware/$p"; chmod 666 "$DIR/rootfs/firmware/$p"
done
setsid chroot "$DIR/rootfs" /firmware/recvCmd >>"$LOG/recvcmd.log" 2>&1 </dev/null &
pgrep -x recvCmd          # 父子两进程

# 第二层 QEMU（关键参数）
LD="$DIR/rootfs/lib64/ld-linux-aarch64.so.1"
LP="$DIR/rootfs/lib64:$DIR/rootfs/lib:$DIR/rootfs/usr/lib"
"$LD" --library-path "$LP" "$DIR/rootfs/usr/bin/qemu-system-aarch64" \
  -M virt,gic_version=3 -cpu cortex-a57 -m 672 -icount shift=auto \
  -kernel "$DIR/sohod64_4325.bin" -dtb notexist -L "$DIR/rootfs/usr/share/qemu" \
  -display none -gdb tcp::12353 \
  -chardev socket,id=ser0,port=5562,host=127.0.0.1,server=on,wait=off,logfile=/var/log/router4325b/patched.log,logappend=off \
  -serial chardev:ser0 \
  -device virtio-net-pci,netdev=network-lan,tx_queue_size=512,rx_queue_size=512,mac=00:1d:aa:39:25:01 \
  -netdev tap,id=network-lan,ifname=qemu4325b-lan,script=no,downscript=no \
  -device virtio-net-pci,netdev=network-wan1,tx_queue_size=512,rx_queue_size=512,mac=00:1d:aa:39:25:02 \
  -netdev tap,id=network-wan1,ifname=qemu4325b-wan1,script=no,downscript=no \
  # ... wan2..wan8 同构（MAC ...:03..09，tap qemu4325b-wan2..8）...
  -device virtio-net-pci,netdev=network-ctrl,mac=00:1d:aa:39:25:0a \
  -netdev tap,id=network-ctrl,ifname=qemu4325b-ctrl,script=no,downscript=no \
  -device virtio-serial-pci -chardev pipe,id=ch0,path="$DIR/rootfs/firmware/serial0" \
  -device virtserialport,chardev=ch0,name=serial0 \
  -device virtio-serial-pci -chardev pipe,id=ch1,path="$DIR/rootfs/firmware/serial1" \
  -device virtserialport,chardev=ch1,name=serial1 \
  -monitor telnet:127.0.0.1:7785,server,nowait \
  -device loader,file="$DIR/fw/platform",addr=0x25fff0 \
  -device loader,file="$DIR/fw/enable_kvm",addr=0x25ffe0 \
  -device loader,file="$DIR/fw/fw_ver",addr=0x25ffac \
  -device loader,file="$DIR/fw/fw_release",addr=0x25ffab \
  -device loader,file="$DIR/fw/tst_mode",addr=0x25ff8b \
  -device loader,file="$DIR/fw/err_code",addr=0x25ff6b \
  -device loader,file="$DIR/fw/model",addr=0x25ff69 \
  -device loader,file="$DIR/fw/memsize",addr=0x25ff67 \
  -device loader,file="$DIR/fw/env_test",addr=0x25ff61 \
  -device loader,file="$DIR/fw/devrand",addr=0x25ff70 \
  -device loader,file="$DIR/fw/magic_file",addr=0x260000 \
  -device loader,file="$DIR/fw/gci_magic",addr=0x4de0000 \
  -device loader,file="$DIR/fw/gci_exp_flag",addr=0x55e0000 \
  -device loader,file="$DIR/fw/gci_exp_file",addr=0x55e0010 \
  -device loader,file="$DIR/fw/magic_file",addr=0x1E0000 \
  -device loader,file="$DIR/fw/routerf2.cfg",addr=0x200000 \
  -device loader,file="$DIR/fw/routercert_def.cfg",addr=0x860000 \
  -device loader,file="$DIR/fw/uffs.img",addr=0x00be0000 \
  -device nec-usb-xhci,id=usb \
  -object memory-backend-file,size=16777216,share=on,mem-path=/dev/shm/ivshmem,id=hostmem \
  -device ivshmem-plain,memdev=hostmem \
  -pidfile /run/router4325b.pid

# 启动验证
tail -f "$LOG/patched.log"      # 含 modified dtb addr from 0x48000000->0x5ff00000
for i in $(seq 1 90); do
  code=$(curl -m5 -s -o /dev/null -w '%{http_code}' http://192.168.1.1/weblogin.htm || true)
  echo "$i $code"; [ "$code" = 200 ] && break; sleep 2
done
```

注：原文还给出 fw 参数文件生成命令、`patch_4325.py`/`patch4325b.py`/`fix_tx.py` 三个脚本（后两个源码未公开，仅运行日志），以及 SSH 端口转发/Firefox SOCKS5 步骤；PoC 中的 10 组网卡 MAC 与 18 条 loader 地址均按原文。

## 变体与关联

- **关联**：[[code-analysis-reverse-firmware-arm64-router-fw-unpacker-chacha20-lz4-legacy-cpio]]（前置固件解包）、[[code-analysis-reverse-firmware-qemu-gdbstub-runtime-patch-globals-port-table]]（运行时写 flags/local_ip）、[[code-analysis-reverse-firmware-veth-sniff-reinject-tcp-checksum-guest-egress]]（fix_tx 修正 guest 出向 TCP 校验和）。
- **关联**：[[code-analysis-reverse-firmware-qemu-system-mips-tap-chroot-soreuseport-patch-dhcp6c]]（tap+bridge+chroot+二进制 patch 的 MIPS 路线）、[[code-analysis-reverse-firmware-buildroot-arm32-qemu-system-full-emulation]]（同版本 Buildroot 重编译系统的 ARM32 路线）、[[code-analysis-reverse-firmware-xiaomi-ax9000-ubi-aarch64-qemu-emulation]]（AArch64 QEMU + 逐服务补锁文件）、固件目录既有另一型号的纯 QEMU 启动尝试卡。
- **变体**：其它架构换对应 `qemu-system-*` 和同架构第一层 VM；没有厂商自带 QEMU 时用发行版 QEMU 或从 GPL 源码编译同版本；`-dtb` 虚名技巧适用于依赖内部 FDT 的固件，其他固件应传匹配 dtb；无 ivshmem 的固件可省 `routerivshmem`；不需要串口命令通道时可省 `recvCmd`/FIFO。
- **边界**：`-M/-cpu/-m`、loader 地址、fw 参数值、MAC、目录名全部强绑定该固件版本（4.3.2.5_RC6，rootfs 配套 QEMU 2.12.1）；换版本必须重新确认。原文未解释单层失败与例外参数的全部根因（仅给现象与日志）；本卡是分析环境构建，不含漏洞利用。

## 检测与防御

- **研究侧**：仿真环境放隔离网络/虚机，桥与 tap/veth 不要接入生产网；保留原始固件与 sha256；`patch_4325.py` 修改后的固件仅用于本地实验。
- **厂商侧**：固件依赖大量可预测的固定物理地址与短文本参数，且依赖特定旧版 QEMU 2.12.1 行为，本身不是安全边界；应给升级包签名、限制调试/串口暴露，管理面加认证与网段限制。
- **检测信号**：宿主机出现 `qemu-system-aarch64` 带 `-dtb notexist -icount shift=auto -gdb tcp::12353`、大量 `-device loader`/`ivshmem-plain`/`virtio-serial-pci` 参数；第一层存在 `br-lan4325b`、`qemu4325b-*` tap、`pkopeer4325b/pkoport4325b` veth、`/dev/shm/ivshmem`、`recvCmd`/`routerivshmem` 进程与 12353/5562/7785 端口监听。
