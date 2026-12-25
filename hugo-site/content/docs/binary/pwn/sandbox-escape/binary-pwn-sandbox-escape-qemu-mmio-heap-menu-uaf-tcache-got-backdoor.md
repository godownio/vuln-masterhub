---
id: binary-pwn-sandbox-escape-qemu-mmio-heap-menu-uaf-tcache-got-backdoor
title: QEMU 自定义 PCI 设备 MMIO 堆菜单 UAF：tcache 投毒覆盖 free@GOT 为内置后门函数实现宿主逃逸
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: qemu-mmio-heap-menu-uaf-tcache-got-backdoor-escape
tags:
- qemu
- virtualization
- escape
- sandbox-escape
- mmio
- uaf
- tcache
- got-overwrite
- heap
- reverse
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1243
  verified_at: '2026-12-14T10:59:27+08:00'
  notes: 已对照原文核对：MMIO 位域 cmd/idx/offset 分派 malloc/free/memcpy、free 不清 global_buf 形成 UAF、glibc2.27 tcache 投毒改 free@GOT 为内置后门 0x6E65F9、strip 逆向方法与 mmap 0x1000000 等要点均与原文一致；原文仅文字描述无 exp 代码，PoC 为按步骤整理的伪代码未实测；无 CVE 与版本区间，未设 versions。与库中 vimu（任意 free+__free_hook）及 custom-device backdoor 卡原语不同，非同链。
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-qemu-mmio-heap-menu-uaf-tcache-got-backdoor/
draft: false
kb_aliases:
- QEMU MMIO 堆菜单 UAF
- QEMU 设备逃逸 tcache 投毒
- free@GOT 覆盖逃逸
- 自定义 PCI 设备堆题
- strip 后的 QEMU 设备逆向
---

## 一句话结论

QEMU 二进制里编入的自定义 PCI 设备把 MMIO 寄存器协议实现成堆菜单：地址高位分派 malloc/free/memcpy 三种命令、`global_buf[idx]` 保存堆指针，且 free 后不清空指针形成 UAF；guest 内 root mmap 设备 BAR 即可操作宿主 qemu 进程的堆，在 glibc 2.27（tcache）下用悬空指针改写 tcache fd 指向 `free@GOT`，连续 malloc 把 GOT 项申请出来改写为二进制内置的后门函数（`system("cat ./flag")`），再触发 free 即在宿主执行命令，完成虚拟机逃逸。

## 原理

- **设备模拟在宿主用户态**：设备通过 `memory_region_init_io` 注册 MMIO 回调（`ooo_mmio_read`/`ooo_mmio_write`），guest 打开 `/sys/devices/pci0000:00/0000:00:04.0/resource0` 并 mmap 后，读写直接落到宿主 qemu 进程的回调函数里，回调中的堆操作影响的是宿主堆。
- **地址位域编码**：`addr` 的 bit20-23 是命令 `cmd`，bit16-19 是槽位 `idx`，低 16 位是块内偏移 `offset`（按有符号 16 位参与地址计算）：
  - `cmd=0`：`global_buf[idx] = malloc(8 * value)`；`idx==15` 时循环初始化 0..14 号槽。
  - `cmd=1`：`free(global_buf[idx])`，但**不清空** `global_buf[idx]`。
  - `cmd=2`：`memcpy(global_buf[idx] + offset, value, size)`。
  - read 侧：`cmd!=15` 且槽非空时从 `global_buf[idx] + offset` 拷出数据返回，否则返回常量 `0x42069`；可作为读原语泄露堆内容。
- **UAF 成因**：free 之后槽位仍保存悬空指针，后续 `cmd=2` 可向已释放 chunk 的用户区写入，等于对 tcache 中空闲块的 fd 指针有写权限。在 glibc 2.27（带 tcache）下：申请一个 chunk 并释放使其进入 tcache → 用 `cmd=2` 改写该 chunk 的 fd 为 `free@GOT` → 连续两次 `cmd=0` malloc，第二次 malloc 返回 `free@GOT` 地址 → 再用 `cmd=2` 把 GOT 项改写成后门地址 → 任意一次 free 触发控制流劫持。
- **后门**：示例二进制中 `sub_6E65F9` 直接调用 `system("cat ./flag")`，因此控制流只需跳到该固定地址即可，无需自己布置参数。
- **无符号逆向方法**：qemu-system-x86_64 被 strip，无法直接搜 `ooo` 相关函数；通过设备类名字符串（如 `ooo_class_init`）定位类初始化函数，再对照 `hw/misc/edu.c` 或同类 QEMU 设备题的 idb 恢复 `pci_ooo_realize`、`memory_region_init_io`、`ooo_mmio_ops` 与 read/write 回调，并从 realize 函数确认 MMIO 空间大小为 `0x1000000`。
- **两个实操坑**：guest 侧 mmap `resource0` 的 size 必须覆盖整个 MMIO 空间（示例 `0x1000000`），只映射 `0x1000` 时 `mmio_write` 会在宿主侧访存越界 SIGSEGV；qemu 启动过程已产生大量堆块，tcache/链表顺序不稳定，可先在 `main_arena` 里挑一个不常用的 0x380 堆块清空，使释放/申请顺序可控，成功率明显提高。
- **无 tcache 环境（旧 glibc）的两条替代路线**：① fastbin attack 把 fd 改到 `global_buf` 全局数组地址（堆指针以 `0x7f` 开头，可绕过 size 检查），把 `global_buf` 本身申请出来实现任意读写，再改 GOT；② 利用堆溢出把堆内容全部覆盖为后门地址，执行 `echo mem > /sys/power/state` 让虚拟机休眠，唤醒时恢复的内存状态触发控制流劫持。
- **exp 投放**：guest 文件系统是 initramfs，可 `gunzip` + `cpio -idmv` 解包，把编译好的静态 exp 放进去后 `find . | cpio -o --format=newc | gzip` 重打包；或把 exp base64 后粘贴进 guest 解码。

## 触发条件

- guest 内为 root（或具备打开 PCI `resource0` 的权限），能 mmap 设备 BAR；qemu 以 `-device <自定义设备>` 启动，未启用 `-sandbox`/seccomp 等阻断。
- 设备 MMIO 回调对 `idx`/`offset`/`size` 校验不足，free 后不清空槽位指针（UAF），且存在可写任意偏移的 memcpy 原语。
- 宿主 qemu 链接带 tcache 的 glibc（2.26+，示例 2.27）；二进制内存在可直达命令执行的后门函数，或另有可泄露 libc/代码基址的读原语。
- guest 侧 mmap 大小覆盖完整 MMIO 空间，避免宿主回调访存越界。

## 利用步骤

1. 逆向 stripped qemu：用设备类名字符串与 `edu.c` 对照恢复设备 realize/read/write 函数，确认 `cmd/idx/offset` 位域、槽位数组 `global_buf` 与 MMIO 空间大小。
2. guest 内打开 `resource0` 并按 MMIO 空间大小 mmap。
3. `cmd=0` 在目标槽位申请一个 chunk，`cmd=1` 释放它（指针不清空）。
4. `cmd=2` 经悬空指针把该空闲 chunk 的 fd 改写为 `free@GOT` 地址（示例 qemu 为固定地址的非 PIE ELF，可直接用绝对地址）。
5. 连续两次 `cmd=0` malloc：第一次取回原 chunk，第二次返回 `free@GOT` 地址；`cmd=2` 向该地址写入后门函数地址（示例 `0x6E65F9`）。
6. 触发任意一次 free（`cmd=1` 或程序自身的 free 调用），控制流跳到后门，宿主执行 `system("cat ./flag")` 读出 flag。
7. 旧 glibc 无 tcache 时改用 fastbin→`global_buf` 任意读写→改 GOT，或堆溢出+休眠唤醒劫持。

## PoC

按位域编码的最小操作序列（伪代码，`mmio_write(addr, value)` 的 value 数据摆放需按反汇编确认高低 32 位）：

```c
int fd = open("/sys/devices/pci0000:00/0000:00:04.0/resource0", O_RDWR|O_SYNC);
void *mmio = mmap(0, 0x1000000, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);

mmio_write(0x000000, size);      // cmd=0 idx=0：malloc(8*size)
mmio_write(0x100000, 0);         // cmd=1 idx=0：free(global_buf[0])，指针未清空
mmio_write(0x200000, free_got);  // cmd=2 idx=0 offset=0：UAF 改写 tcache fd -> free@GOT
mmio_write(0x000000, size);      // malloc 取回原 chunk
mmio_write(0x000000, size);      // malloc 返回 free@GOT
mmio_write(0x200000, backdoor);  // 把 free@GOT 改写为后门地址
mmio_write(0x100000, 0);         // 再次 free 触发后门
```

说明：`cmd` 在 addr 的 bit20-23、`idx` 在 bit16-19、`offset` 在低 16 位；示例后门地址为二进制内固定偏移。原文仅文字描述利用过程、未附 exp 代码与执行截图，本卡按原文步骤整理，未在本地复现。

## 变体与关联

- 与 `[[binary-pwn-sandbox-escape-qemu-vimu-mmio-arbitrary-free-tcache-free-hook]]` 对比：Vimu 是"任意 free mmap 假 chunk → tcache 投毒 → `__free_hook`=system"；本卡是"free 不清指针的 UAF → tcache 投毒 → `free@GOT`=内置后门"，原语与劫持目标均不同。
- 同目录其它 QEMU 设备逃逸：`[[binary-pwn-sandbox-escape-qemu-pci-mmio-oob-function-pointer-escape]]`（MMIO OOB 改函数指针）、`[[binary-pwn-sandbox-escape-qemu-tulip-descriptor-length-oob-function-pointer]]`（网卡描述符 OOB）、`[[cve-2020-14364-qemu-ehci-usb-oob-arbitrary-rw-escape]]`（EHCI USB OOB）。
- 无后门且开 PIE 时：先用 read 原语泄露堆地址与 libc 地址，再打 `__free_hook`/GOT；宿主 glibc ≥2.32 有 safe-linking、≥2.34 无 `__free_hook` 时需换目标或对 fd 编码。
- 休眠唤醒劫持变体：`echo mem > /sys/power/state` 触发 ACPI 休眠/唤醒流程，恢复的堆内容若被覆盖为攻击者数据可劫持控制流，属同一设备堆溢出的另一条出口。

## 检测与防御

- 设备回调严格校验 `idx`/`offset`/`size` 边界；free 后立即清空 `global_buf[idx]`；不要把 guest 可控的指针/偏移直接交给堆管理器。
- QEMU 运行加固：`-sandbox on`、seccomp 白名单、最小权限用户运行、只暴露必要设备；flag 文件只读挂载并限制 qemu 进程执行命令的能力。
- 利用检测（分析视角）：guest 内对 PCI `resource0` 的 mmap 与高频 MMIO 读写；宿主 qemu 出现 `free(): invalid pointer`、tcache 计数异常、GOT/`__free_hook` 区域被改写；mmap 区域内出现伪造的堆块头。
- CTF 出题侧：PIE/Full RELRO 只提高门槛，根治仍是设备逻辑边界校验；不要把裸 free/memcpy 暴露给 guest 可控参数。
