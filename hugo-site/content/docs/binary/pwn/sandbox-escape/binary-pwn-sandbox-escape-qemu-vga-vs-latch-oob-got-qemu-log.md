---
id: binary-pwn-sandbox-escape-qemu-vga-vs-latch-oob-got-qemu-log
title: QEMU 改版 Cirrus VGA 设备逃逸：SR 寄存器命令协议下 vs/latch 相邻数组越界任意写，GOT 覆盖 printf_chk→qemu_log、vfprintf→system 实现参数可控命令执行
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: qemu-vga-vs-latch-adjacent-array-oob-got-qemu-log-escape
tags:
- qemu
- virtualization
- escape
- vga
- cirrus
- oob
- adjacent-array
- arbitrary-write
- got-hijack
- sandbox-escape
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1240
  verified_at: '2026-12-14T09:54:46+08:00'
  notes: 已对照原文核对：cydf-vga 为 Cirrus CLGD 54xx 改版（device_id 0xB8/vendor 0x1013，字符串 Cydf CLGD 54xx VGA）、sr[0xCC]%5 命令协议与 sr[0xCD]=idx、vs[16] 与 latch[4] 相邻（0x133D8/0x134D8）致 vs[0x10] 重叠 latch[0]、cmd4 跳过 max_size 检查的堆溢出、latch[0] 经 cydf_vga_mem_read 拼任意地址、/dev/mem 映射 0xa0000 与 0x3C4/0x3C5 或 BAR1 MMIO 交互、qemu_logfile→vfprintf→system 与 printf_chk→qemu_log 的 GOT 链均与原文一致；未验证点：原文未附完整 exp（仅外链脚本），PoC 为按利用步骤整理的最小骨架，未实际复现，confidence=medium 合适；定制 QEMU 构建无上游受影响版本，未设 affected_versions。
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-qemu-vga-vs-latch-oob-got-qemu-log/
draft: false
kb_aliases:
- cydf-vga 逃逸
- QEMU VGA 设备越界写
- vs 数组越界 latch
- qemu_log vfprintf GOT 劫持
- VGA SR 寄存器命令协议
- 虚拟化逃逸
---

## 一句话结论

QEMU 中基于 Cirrus CLGD 54xx VGA 改写的自定义设备把命令协议挂在 VGA SR 寄存器（sr[0xCC]=cmd、sr[0xCD]=idx、sr[0xCE]=value 高位）与 0x10000 起的 legacy 显存窗口上，其中 `vs[16]` 缓冲区数组的 idx 上界写成 0x10，使 `vs[0x10]` 与相邻的 `latch[4]` 数组重叠；guest 先用 `cydf_vga_mem_read` 把 `latch[0]` 拼成任意 32 位地址，再以 idx=0x10 执行写命令即可向宿主 qemu 进程任意地址写，配合无 PIE 的 GOT 覆盖（`printf_chk`→`qemu_log`、`vfprintf`→`system`、`qemu_logfile`→bss 命令串）完成 VM→宿主的命令执行。

## 原理

- **设备模型在宿主进程内运行**：QEMU 的 `memory_region_init_io` 把 guest 对 MMIO/PMIO 的访问分派到宿主进程内的回调（`cydf_vga_mem_read/write`、`cydf_vga_ioport_write` 等），这些回调里的越界访问直接落在宿主 qemu 进程内存上，是逃逸的根因。
- **设备识别与改版定位**：`cydf_vga_class_init` 中 device_id=0xB8、vendor_id=0x1013、class_id=0x300，字符串 "Cydf CLGD 54xx VGA"；与上游 `hw/display/cirrus_vga.c` 对比可知是 Cirrus VGA 的改版，差异集中在 `cydf_vga_mem_write` 新增的 `0x10000-0x18000` 地址段处理，并在 `CydfVGAState` 尾部新增 `VulnState vs[16]`（每项 buf 指针/max_size/cur_size）与 `latch[4]`（0x133D8 与 0x134D8）。
- **命令协议**：进入命令分支需 `vga.sr[7] & 1`（显存写走命令模式）；`cmd = sr[0xCC] % 5`，`idx = BYTE2(mem_value)`（sr[0xCD] 非零时被拼进 mem_value 的 16-23 位），`mem_value` 低 8 位为数据：
  - cmd 0：`malloc((u16)mem_value)`（≤0x1000）存入 `vs[vulncnt++]` 并记 max_size；
  - cmd 1：把 `vs[idx].max_size` 改为 `(u16)mem_value`（≤0x1000）；
  - cmd 2：`__printf_chk(1, vs[idx].buf)`；
  - cmd 3：`cur_size < max_size` 时逐字节写；
  - cmd 4：只检查 `cur_size > 0xFFF`，不检查 max_size，逐字节写。
- **漏洞 1（堆溢出）**：cmd 1 可把 max_size 改大而堆块不 realloc，cmd 4 的写路径又完全跳过 max_size 检查（仅以 0xFFF 为上界），小块可写到 0x1000，形成宿主堆溢出。
- **漏洞 2（相邻数组越界）**：idx 检查为 `BYTE2(mem_value) <= 0x10`，而 `vs` 只有 16 项（vs[0]~vs[0xF]）；`vs[0x10]` 的 buf/max_size/cur_size 字段正好覆盖紧随其后的 `latch` 数组（0x133D8+0x100=0x134D8），即 `vs[0x10].buf` 读取的就是 `latch[0]`。
- **任意写原语**：`cydf_vga_mem_read` 分两次把目标地址拼进 `latch[0]`（首次 `latch[0] = addr | latch` 填低位，再次 `latch[0] = (u32)addr << 16` 填高位段）；随后设置 idx=0x10 执行 cmd 4，写入即发生在 `vs[0x10].buf`（=latch[0]）指向的地址。程序未开 PIE，bss/GOT/PLT 都位于低 4GB，32 位地址控制已足够。
- **GOT 劫持链**：`qemu_log(fmt, ...)` 在 `qemu_logfile != NULL` 时调用 `vfprintf(qemu_logfile, fmt, va)`。把 bss 中的命令串地址写入全局 `qemu_logfile`，把 `vfprintf` GOT 覆盖为 `system` 的 PLT 地址，再把 `printf_chk` GOT 覆盖为 `qemu_log`；cmd 2 触发 `__printf_chk(1, vs[idx].buf)` 时实际调用 `qemu_log`，进而 `system(qemu_logfile)`——system 只取第一个参数，正是 bss 上的命令串，完成参数可控的命令执行。
- **交互方式**：`0xa0000-0xbffff` 是 VGA legacy 显存窗口（`low_mem` 区域，0x20000 大小），没有对应 PCI BAR 文件可直接 mmap；利用 `/dev/mem` 映射该物理地址段即可访问 `cydf_vga_mem_read/write`。SR 寄存器有两种设置途径：访问 BAR1 MMIO（0xfebc1000，`cydf_mmio_write` 中 addr≤0xFF 转 `cydf_vga_ioport_write`），或直接用 in/out 指令访问 0x3b0-0x3df 端口（0x3C4 写索引、0x3C5 写值）。

## 触发条件

- guest 内拥有 root（或可读写 `/dev/mem`、访问设备资源）权限；这是 QEMU 设备逃逸的常规前提。
- 目标 QEMU 编入了该自定义 VGA 设备（device_id 0xB8/vendor 0x1013），且宿主 qemu 二进制无 PIE（GOT/PLT/bss 低地址、GOT 可写）。
- 可向 legacy VGA 窗口 0xa0000-0xbffff 发起内存写（`/dev/mem` mmap）并设置 SR 寄存器（MMIO BAR1 或 0x3C4/0x3C5 端口）。
- 宿主编译未启用 FORTIFY 之外的额外缓解（原文二进制无 PIE；GOT 可写）。

## 利用步骤

1. 逆向设备：在 qemu-system 中定位 cydf-vga 的 realize/class_init 与 mem/ioport 回调，对照上游 cirrus_vga.c 找出 `cydf_vga_mem_write` 新增命令分支及 `vs`/`latch` 布局。
2. 通过 ioport 或 MMIO 设置 `sr[7]|=1`、`sr[0xCC]=cmd`、`sr[0xCD]=idx`，向 0xa0000+0x10000 起地址写入触发命令，验证 cmd 0/1/2/3/4 语义。
3. 构造任意写：两次 `cydf_vga_mem_read`（先低后高）把目标地址写入 `latch[0]`；设 `sr[0xCD]=0x10`、cmd=4，逐字节写入目标地址（每字节一次写命令，cur_size 自动递增）。
4. 向 bss 可写数据区写入命令串（如 `cat /root/flag`），把该地址写进全局 `qemu_logfile`。
5. GOT 覆盖：把 `vfprintf` GOT 写成 `system` PLT；把 `printf_chk` GOT 写成 `qemu_log` 地址（均通过第 3 步任意写完成）。
6. 用 cmd 0 分配一个缓冲区并写入任意内容，cmd 2 触发 `printf_chk(1, buf)` → `qemu_log` → `vfprintf`(=system)(`qemu_logfile`) → 宿主执行命令。

## PoC

无完整可执行 PoC（原文只给出漏洞函数伪代码与利用步骤，exp 脚本在外链仓库，未随文提供）。最小利用骨架：

```text
# guest 内 root
fd = open("/dev/mem", O_RDWR)
vga = mmap(fd, 0xa0000, 0x20000)         # legacy VGA 窗口 -> cydf_vga_mem_read/write

# 设置 SR：sr[7]=1（命令模式）, sr[0xCC]=cmd, sr[0xCD]=idx
outl(0x3C4, 0x07); outl(0x3C5, 0x01)
outl(0x3C4, 0xCC); outl(0x3C5, cmd)
outl(0x3C4, 0xCD); outl(0x3C5, idx)

# 任意写：两次读拼 latch[0] = target（低 32 位足够，qemu 无 PIE）
read16(vga + 0x10000)                     # latch 低位 = addr
read16(vga + 0x10000)                     # latch 高位段 = addr<<16
outl(0x3C4, 0xCC); outl(0x3C5, 4)         # cmd 4
outl(0x3C4, 0xCD); outl(0x3C5, 0x10)      # idx=0x10 -> vs[0x10].buf == latch[0]
write8(vga + 0x10000, byte)               # *target = byte
```

按第 4-5 步依次写 bss 命令串、`qemu_logfile`、`vfprintf` GOT、`printf_chk` GOT，再 cmd 2 触发。

## 变体与关联

- 关联 [[binary-pwn-sandbox-escape-qemu-pci-mmio-oob-function-pointer-escape]]：同为自定义设备 OOB 改宿主函数指针，但该卡用 `buffer[index]` 越界直接改 `log_handler`，本卡是相邻数组重叠 + GOT 覆盖链。
- 关联 [[binary-pwn-sandbox-escape-qemu-vimu-mmio-arbitrary-free-tcache-free-hook]]：同为目标定制设备，利用原语不同（任意 free + tcache 投毒 vs 相邻数组越界任意写）。
- 变体：cmd 0 在 `vulncnt=0x10` 时同样会写到 `vs[0x10]`（即 latch），可作另一条越界写入口；若目标有 PIE，需要先借助 cmd 2 的 `printf_chk` 或堆溢出泄露指针再计算地址。
- 关联 [[binary-pwn-sandbox-escape-qemu-vexx-cmb-offset-oob-timer-callback-escape]]、[[binary-pwn-sandbox-escape-qemu-tulip-descriptor-length-oob-function-pointer]]：QEMU 设备越界类逃逸的其他机制。

## 检测与防御

- 检测：宿主机对 `/dev/mem` 的 mmap、guest 内对 0xa0000-0xbffff 的异常写入与 0x3C4/0x3C5 高频 SR 操作；qemu 进程 GOT 段被写入、`qemu_logfile` 指向堆外/数据区地址、`vfprintf`/`printf_chk` 解析到非 libc 地址；qemu 进程意外创建子进程（system 调用）。
- 防御：设备模拟代码对数组下标做严格上界检查（idx < 16）、写路径统一校验 `cur_size < max_size`；编译 QEMU 时启用 PIE/RELRO 全保护；生产环境不加载非必要自定义设备；guest 侧限制 `/dev/mem` 访问（CONFIG_STRICT_DEVMEM）。
- 审计：排查自定义 QEMU 设备中所有以 guest 可控字段做数组下标/指针的读写回调，重点看相邻结构体数组的边界与命令协议寄存器。
