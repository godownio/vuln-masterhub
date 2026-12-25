---
id: binary-pwn-sandbox-escape-qemu-megasas-quick-read-heap-overflow-funcptr
title: QEMU MegaRAID(megasas) 设备 megasas_quick_read 堆溢出：size/offset 校验错位使 calloc 缓冲区越界写，覆盖相邻 frame_header 泄露 get_flag 并劫持 write 函数指针逃逸
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: qemu-megasas-quick-read-heap-overflow-frame-header-funcptr-escape
tags:
- qemu
- virtualization
- escape
- megasas
- pci
- dma
- heap-overflow
- function-pointer
- sandbox-escape
- kernel-module
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1292
  verified_at: '2026-12-15T06:16:48+08:00'
  notes: 已对照原文与 8 张截图核对：megasas_quick_read 溢出条件（size+offset>=block->size 时 memcpy block->size）、frame_header 结构、堆布局图、get_flag 泄露与 flag{Nice to meet you!} 日志均一致；原 exp 未复跑。
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-qemu-megasas-quick-read-heap-overflow-funcptr/
draft: false
kb_aliases:
- QEMU megasas 逃逸
- megasas_quick_read
- MegaRAID SAS 1078
- QEMU 设备堆溢出逃逸
- frame_header 函数指针
- QEMU heap overflow escape
- pci_dma_read 堆溢出
---

## 一句话结论

QEMU 自定义 MegaRAID(`megasas`) 设备的 `megasas_quick_read()` 用 guest 传入的 `{offset,size,block_id}` 计算 `buff_size=(size+offset+7)&~7` 分配 `calloc` 缓冲，但当 `size+offset >= block->size` 时却按 `block->size` 从 `buff+offset` 起拷贝，长度可与 `buff_size` 不匹配造成堆溢出；guest 通过内核模块 `ioremap` MMIO + `writel` 与设备交互、用 block 分配/释放做堆布局把溢出 `buff` 放到 `frame_header` 前一块，先覆盖 `frame_header.size` 借 `frame_buff` 泄露 `get_flag`/堆地址，再二次溢出覆盖 `frame_header.write = get_flag` 并在 `megasas_framebuffer` 传输校验 `size==0x200` 的约束下调用该函数指针拿到 flag，完成 QEMU→宿主的虚拟机逃逸。

## 原理

- **漏洞函数**：`megasas_quick_read(mainState *mega_main, uint32_t addr)`：`pci_dma_read(pci_dev, addr, &reader, sizeof(reader))` 读入 guest 可控的 `{uint32_t offset; uint32_t size; uint32_t readback_addr; uint32_t block_id;}`；`block=&Blocks[block_id]`；`buff_size=(size+offset+0x7)&0xfff8`；校验 `if(!buff_size || buff_size<offset || buff_size<size) return;` 后 `buff=calloc(buff_size,1)`；分支 `if(size+offset >= block->size) memcpy(buff+offset, block->buffer, block->size); else memcpy(buff+offset, block->buffer, size);`；再 `pci_dma_write(..., readback_addr, buff+offset, size)`；`free(buff)`。
- **溢出成因**：`buff` 只按 `size+offset` 大小分配，`size+offset>=block->size` 分支的拷贝长度却是 `block->size`、目的从 `buff+offset` 开始——只要 `block->size > size` 且 `offset >= block->size - size`（可由 `offset`≤0xffff 满足），写入终点 `offset+block->size` 就超出 `buff_size`，多出的 `block->size-size` 字节盖到相邻堆块上。校验只约束了 `buff_size` 与 `offset`/`size`，没约束 `offset+block->size`。
- **设备交互基础**：qemu `-device megasas` 模拟 MegaRAID SAS 1078（`lshw -C storage` 见 memory `feb00000-feb3ffff` 等；文章用 MMIO `0xfeb80000`：`ioremap(0xfeb80000,0x1000)`、`writel(val, piomem+reg)`；QEMU 侧落 `megasas_queue_write()` → `handle_plus_write(&mega_main, addr>>2, val)`）。
- **关键结构 `frame_header`**：`{uint32_t size; uint32_t offset; void *frame_buff; void (*get_flag)(void *dst); void (*write)(void *dst, void *src, uint32_t size); uint32_t reserved[56];}`。guest 可分配 ≤0x80000 的 block，用 `pci_dma_read/write` 在 guest 内存与 `frame_buff`、`megasas_framebuffer_store/readback` 在 `frame_buff` 与 block 之间传数据。
- **堆布局**：先大量分配大 block 占位（size<0x80000），释放一块后重新分配切出 `Block(Size-0x110)+Block(0x110)`，再切出 `Block(0x210)+Block(0x310)`；释放 0x110 与 0x210 的 block，让随后分配的 `frame_header`、`frame_buff` 落到该位置；最后释放 0x310 的 block 给溢出用的 `buff` 占位。此时顺序为 `[Block(Size)][Block(余量)][frame_buff][buff][frame_header][Block(Size)]`，`buff` 溢出向后正好覆盖 `frame_header`。
- **信息泄露**：构造 `reader`（`reader->offset=0x100-0x40+0x18`、`reader->size=0x200+0x40-0x18`、`heapheader[1]=0x115`、`hsize=0x200+0x310+0x10+0x20` 等）把相邻 `frame_header.size` 改大，使 `frame_buff` 能读到 `frame_header` 区域，从中取得 `frame_buff` 堆地址与 `get_flag` 函数地址（内核日志：buff_addr/write_addr/get_flag_addr）。
- **控制流劫持**：因每次传输都校验 `frame_buff` 的 size 必须等于 `0x200`，需释放原 `frame_header`/`frame_buff` 后重新分配恢复同样布局，二次溢出写入 `header->frame_buff=fheader_buff_addr`、`header->write=fheader_get_flag_addr`，再触发 `header->write(...)` 调 `get_flag` 打印 flag。
- **环境差异**：Ubuntu 16.04 的 glibc 堆分配能凑出相邻布局，18.04 上反复占位也对不齐；调试 `sudo gdb -p $PID`（gdb 异常可去掉 PIE 重编 QEMU 或编新版 gdb）。

## 触发条件

- QEMU（示例 3.1.0-rc5）合入了带 `megasas_quick_read` 及 `frame_header`/`Blocks` 这套自定义逻辑的 `megasas.c`，并以 `-device megasas` 启动；
- guest 有 root（可编译/加载内核模块、`ioremap` MMIO 寄存器、`writel` 触发设备路径）；
- guest 堆分配器的行为（glibc 版本）能把 `frame_buff`、`frame_header` 与溢出缓冲摆到相邻；
- 已知（或能从 `frame_buff` 读出）`get_flag` 地址。

## 利用步骤

1. 编译 QEMU（`./configure --enable-kvm --target-list=x86_64-softmmu --enable-debug`），加载改过的 `megasas.c`；启动 `qemu-system-x86_64 -m 2048 -hda Centos7-Guest.img --enable-kvm -device megasas`。
2. 在 guest 写内核模块：`ioremap(0xfeb80000,0x1000)`、`writel(0x41, piomem+4)` 验证触发 `megasas_quick_read`；用 `lshw -businfo/-C storage` 找设备 MMIO。
3. 堆布局：分配大 block 占位 → 释放并重分配切出 0x110/0x210/0x310 小块 → 让 `frame_header`/`frame_buff` 占 0x110/0x210，0x310 留给溢出 `buff`。
4. 第一次溢出（信息泄露）：按 `reader->offset=0x100-0x40+0x18`、`size=0x200+0x40-0x18`、`hsize=...` 构造，`writel(virt_to_phys(reader)+0x10+0x18-0x200, piomem+4*8)` 发送，溢出改 `frame_header.size`，再从 `frame_buff` 读回 `frame_buff` 堆地址与 `get_flag` 地址。
5. 释放原 `frame_header`/`frame_buff` 重新分配恢复布局，二次溢出写入 `hframe_buff=fheader_buff_addr`、`hwrite=fheader_get_flag_addr`。
6. 触发 `header->write` → `get_flag` 执行；原文日志得到 `flag{Nice to meet you!}`。

## PoC

```c
// 初始化触发（guest 内核模块骨架）
#define VDA_IOMEM_BASE (0xfeb80000)
void *piomem = ioremap(VDA_IOMEM_BASE, 0x1000);
writel(0x41, piomem + 4);            // 触发 megasas_quick_read 路径

// 溢出 reader 布局（原文片段）
struct { uint32_t offset, size, readback_addr, block_id;
         uint64_t heapheader[2]; uint32_t hsize, hoffset; } *reader = kzalloc(0x1000, GFP_KERNEL);
reader->offset = 0x100-0x40+0x18;
reader->size   = 0x200+0x40-0x18;
reader->heapheader[1] = 0x115;
reader->hsize  = 0x200+0x310+0x10+0x20;
writel(virt_to_phys(reader)+0x10+0x18-0x200, piomem+4*8);

// 二次溢出写函数指针
reader->hframe_buff = fheader_buff_addr;
reader->hwrite      = fheader_get_flag_addr;
```

（原文完整 exp 在作者 github；本机未复跑。）

## 变体与关联

- 同类 QEMU 设备 DMA/MMIO 堆溢出逃逸：见 [[binary-pwn-sandbox-escape-qemu-dma-buffer-oob-enc-funcptr-system]]、[[binary-pwn-sandbox-escape-qemu-pci-mmio-oob-function-pointer-escape]]、[[binary-pwn-sandbox-escape-qemu-tulip-descriptor-length-oob-function-pointer]]。
- 变体：可把 `frame_header` 的 `get_flag`/`write` 换成其他可调用指针（如 system）或尝试覆盖 `frame_buff` 指针；`frame_buff size==0x200` 校验是二次覆盖的约束点。
- 边界：无 `-device megasas`、guest 无 root、堆布局凑不出相邻、SMEP 等不适用（这是 QEMU 宿主进程堆，不是内核）。

## 检测与防御

- 检测：QEMU 设备代码中 `pci_dma_read` 后直接按 guest 值 `calloc` 并 `memcpy`、长度比较与分配长度来源不一致；guest 内核加载异常模块操作 MMIO 寄存器。
- 防御：对 guest 传入的 offset/size/length 做严格范围校验并与目标缓冲区大小比较；设备 IOMMU/内存隔离；不运行带自定义设备代码的 QEMU 或及时更新 QEMU；guest 侧监控异常内核模块加载与 MMIO 访问。
