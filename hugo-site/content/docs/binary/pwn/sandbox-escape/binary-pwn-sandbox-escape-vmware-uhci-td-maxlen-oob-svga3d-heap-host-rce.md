---
id: binary-pwn-sandbox-escape-vmware-uhci-td-maxlen-oob-svga3d-heap-host-rce
title: VMware UHCI 传输描述符 MaxLen 越界写逃逸：guest 发单个 OUT TD 用超长 MaxLen 撑破 0x58 URB 缓冲区，借 SVGA3D 着色器/资源容器堆布局半暴力泄 vmware-vmx 与 kernel32 基址并覆盖资源容器函数指针调 WinExec（ZDI-19-421）
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: vmware-uhci-td-maxlen-oob-svga3d-host-rce
tags:
- vmware
- virtualization
- escape
- uhci
- usb
- oob-write
- svga3d
- heap-grooming
- windows
- sandbox-escape
cve: []
severity: critical
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
affected_versions: VMware Workstation 15.0.3（原文分析环境，15.0.4 修复，VMSA-2019-0005.1）
verification:
  verified_by: V1276
  verified_at: '2026-12-14T22:57:21+08:00'
  notes: 已对照原文及 8 张图核对：uhci_td 结构、单个 OUT TD 的 MaxLen 撑破 0x58（TD 数量*0x40+0x18）缓冲区并在 VCRUNTIME140!memcpy/rep movs 触发访问违例、NewURB(vmware_vmx+0x165710) 把 MaxLen 累加进光标、WriteOOB 5-TD 组合（3 个 SOF MaxLen=0x40 每次 +0x41、第 4 个 SOF 按 offset、第 5 个 OUT）、SVGA3D 着色器 0x158 空洞与 0x150 资源容器/0x160 数据与相邻容器堆布局、0x138 数据指针 LSB 0xa0 改 0x00 泄 vmware-vmx（光标 0x280）、vmware_vmx+0x7D42D8 泄 kernel32、覆盖 0x120 字节写 calc.exe 与 kernel32!WinExec 经 SVGA_3D_CMD_SURFACE_COPY 触发，均与原文一致；affected_versions 与原文“基于 Workstation 15.0.3、15.0.4 修复、VMSA-2019-0005.1”一致，保留；无 CVE 编号，cve 留空；frontmatter 无 sources/source_url；未验证点：未复现。
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-vmware-uhci-td-maxlen-oob-svga3d-heap-host-rce/
draft: false
kb_aliases:
- ZDI-19-421
- VMware UHCI 逃逸
- uhci_td MaxLen
- URB 越界写
- SVGA3D 堆布局
- 资源容器函数指针 WinExec
- VMware Workstation VM escape
---

## 一句话结论

guest 安装 `uhci_hcd` 后向虚拟 USB 控制器的 Bulk 端点发送特制 OUT 传输描述符（TD）：目标缓冲区大小按 `TD 数量*0x40+0x18` 计算，而 `memcpy` 长度由 `token` 的 `MaxLen` 子字段（bit 21-31）决定，发送单个 TD（0x58 缓冲）却把 `MaxLen` 设大就能溢出宿主 `vmware-vmx` 堆；`NewURB()` 又把每个 TD 的 `MaxLen` 累加进"光标"从而控制后续 TD 的写入地址，形成相对偏移的任意写。配合 SVGA3D 在宿主进程内布置着色器空洞、资源容器与相邻数据缓冲区，用 5 个 TD 组成的 `WriteOOB` 精确改写资源容器的数据指针/函数指针：先泄 `vmware-vmx` 与 `kernel32` 基址绕过 ASLR，最后把 `calc.exe` 字符串和 `kernel32!WinExec` 写进资源容器并借 `SVGA_3D_CMD_SURFACE_COPY` 触发，在宿主机执行命令完成虚拟机逃逸。

## 原理

- **数据通路**：guest 的 `uhci_hcd` 与宿主端主机控制器接口（HCI）通信，以 TD 描述 URB；TD 结构为 `{ u32 link; u32 status; u32 token; u32 buffer; }`。`token` 低 8 位是分组 ID（OUT=0xE1，SOF 等），`MaxLen` 位于 bit 21-31。
- **长度计算错误**：`vmware-vmx` 为目标缓冲区分配 `TD数量*0x40+0x18` 字节（1 个 TD 即 0x58），但 `memcpy` 的拷贝字节数由 TD 的 `MaxLen` 决定（按 `MaxLen+1`）。单个 TD 配超大 `MaxLen` 就使 `rep movs` 越过 0x58 缓冲区写坏紧随其后的堆块（调试中在 `VCRUNTIME140!memcpy` 触发访问违例，调用栈为 `vmware_vmx+0x44d47` 等 UHCI 处理函数）。
- **写入地址可控**：`NewURB()`（`vmware-vmx+0x165710`）每收到一个 TD 就把其 `MaxLen` 累加进光标变量，光标指示下一个 TD 数据的写入位置。因此一串 TD 可以先把光标推进到任意相对偏移，再由最后一个 OUT TD 把 payload 写到该位置——这就是 `WriteOOB(data, size, offset)` 原语：前 3 个 SOF TD 各 `MaxLen=0x40`（每次光标 +0x41），第 4 个 SOF TD 用根据 `offset` 算出的 `MaxLen` 把光标推到目标，第 5 个 OUT TD 写入数据。
- **堆布局（SVGA3D）**：宿主侧 `vmware-vmx` 用 DX11Renderer 处理 SVGA3D 请求。exp 先创建 0x158 大小的"空洞"（正好是 5 个 TD 加缓冲区头 5*0x40+0x18），再在洞里放 0x150 的资源容器（surface），每个资源容器指向一个 0x160 的数据缓冲区，另创建两个 0x160 的"相邻"资源容器；随后释放剩余 0x158 着色器，形成 0x158 空洞与 0x150 资源容器交替的布局——`WriteOOB` 发送的 5-TD 缓冲区正好落进空洞并损坏紧随其后的资源容器。
- **泄露 vmware-vmx 基址**：资源容器内偏移 0x138 是数据缓冲区指针。把该指针最低有效字节从 0xa0 改成 0x00，它就从原数据缓冲区指到附近的 0x160"相邻"资源容器，而后者含函数指针；guest 用 `SVGA_3D_CMD_SURFACE_COPY` 把数据拷回，读到函数指针即得 `vmware-vmx.exe` 基址。光标要移动 `0x140`（缓冲区头 0x18 之后可控部分）+ `0x8`（资源容器堆头）+ `0x138`（指针偏移）= `0x280` 字节才能改到该字节。
- **泄露 kernel32 基址**：改为用整个指针覆盖，把 `vmware_vmx_base+0x7D42D8`（`Kernel32!MultiByteToWideCharStub` 在导入地址表中的存储地址）写进资源容器的数据指针，再 surface copy 读回 `kernel32.dll` 基址。
- **宿主机代码执行**：第三次 `WriteOOB` 覆盖资源容器的 0x120 字节：写入 `calc.exe` 字符串、补齐必要字段、把偏移 0x120 的函数指针覆盖为 `kernel32!WinExec`。guest 遍历 2400 个 surface 触发 `SVGA_3D_CMD_SURFACE_COPY`，命中被破坏的资源容器时宿主进程调用 `WinExec("calc.exe")`。
- 整套利用是"半暴力"的：堆布局后按固定次数（如 64 次 WriteOOB、遍历 2400 个 surface）尝试，命中即成功；不需要精确控制宿主地址空间。

## 触发条件

- 目标为未打补丁的 VMware Workstation 15.0.3（该漏洞影响多种 VMware 产品，15.0.4 修复）。
- guest 内已有代码执行（发送恶意 TD 需要 guest 内核/驱动权限），目标虚拟机的 USB 控制器（UHCI）与 SVGA3D 图形加速处于启用状态。
- 宿主 `vmware-vmx` 进程正常处理 UHCI 与 SVGA3D 请求；宿主机未启用会阻断该路径的额外加固。
- 攻击者掌握 guest 内的驱动/内核执行能力，用于构造 TD 与 SVGA FIFO 命令。

## 利用步骤

1. **触发验证**：guest 构造 1 个 OUT TD（`token` PID=0xE1、`MaxLen` 大于 0x40）发送到 Bulk 端点；宿主 `vmware-vmx` 在 `memcpy` 崩溃，确认 0x58 缓冲区被撑破。
2. **堆布局**：定义 0x5000 Context 与 0x1000 `SPRAY_OBJ`；创建 2400 个 0x158 着色器并绑定喷射；交替释放偶数着色器并用 0x150 资源容器（surface）填充，同时创建 0x160 相邻资源容器；释放剩余着色器留下 0x158 空洞。
3. **实现 WriteOOB**：每次发送 5 个 TD（3 个 SOF `MaxLen=0x40`、1 个 SOF 按 offset 计算 `MaxLen`、1 个 OUT 携带数据），落进空洞后损坏相邻资源容器。
4. **泄 vmware-vmx**：`WriteOOB` 把资源容器数据指针 LSB 改为 0x00（光标偏移 0x280），遍历 surface 用 `SVGA_3D_CMD_SURFACE_COPY` 读回相邻容器中的函数指针，得到 `vmware-vmx.exe` 基址。
5. **泄 kernel32**：`WriteOOB` 把数据指针整体覆盖为 `vmware_vmx_base+0x7D42D8`（IAT 中 `MultiByteToWideCharStub` 地址），surface copy 读回 `kernel32.dll` 基址。
6. **执行**：`WriteOOB` 覆盖资源容器 0x120 字节，写入 `calc.exe` 与 `kernel32!WinExec` 指针；遍历 2400 个 surface 触发 `SVGA_3D_CMD_SURFACE_COPY`，宿主 `vmware-vmx` 调用 `WinExec("calc.exe")`，逃逸完成。

## PoC

```c
// TD 结构（guest 侧构造）
struct uhci_td { u32 link; u32 status; u32 token; u32 buffer; };
// token: PID = token & 0xFF (OUT=0xE1, SOF 等); MaxLen = token >> 21

// WriteOOB(data, size, offset) 的 5-TD 组合（伪代码）
td[0..2].token = USB_PID_SOF | (0x40 << 21);       // 每次光标前进 0x41
td[3].token     = USB_PID_SOF | (f(offset) << 21); // 用 offset 计算 MaxLen，把光标推到目标
td[4].token     = USB_PID_OUT | ((size - 1) << 21);// 把 data 写到光标位置
td[3].link = &td[4]; td[2].link = &td[3]; /* ... 依次链接 */

// 资源容器破坏（示意）
*(uint8_t*)(container_data_ptr) = 0x00;            // 泄 vmware-vmx：改指针 LSB
*(uint64_t*)(container_data_ptr) = vmware_vmx_base + 0x7D42D8; // 泄 kernel32
strcpy(container + 0x00, "calc.exe");              // 最终：写命令串
*(uint64_t*)(container + 0x120) = kernel32_WinExec;// 函数指针位置
```

原文未附完整 exp 源码；上述为按其给出的结构与地址计算整理的关键片段。

## 变体与关联

- 与"VMware GuestRPC 后门通道"类卡的区别：本卡是 UHCI 设备模拟器中的内存破坏（越界写 + 堆布局 + ASLR 绕过），GuestRPC 卡是利用合法后门通道执行命令，机制完全不同。
- 同属虚拟机逃逸的其它设备模拟器案例：bhyve E82545 网卡 TSO/UDP 校验和越界写（栈溢出 + ROP 栈迁移），思路都是"guest 控制设备描述符字段 → 宿主模拟器按错误长度写入 → 宿主堆/栈破坏"。
- SVGA3D 的堆布局可替换为其它固定大小的宿主对象（着色器/surface/资源容器），核心是找到与"5 个 TD + 头 0x18 = 0x158"对应的对象尺寸并制造空洞。
- 泄露与执行都依赖把资源容器数据指针导向可读回 guest 的 surface，属于"宿主对象指针损坏 → 半暴力扫描"的通用逃逸模式。

## 检测与防御

- 修复：升级到 VMware Workstation 15.0.4 及以上（VMSA-2019-0005.1）；关注同系列其它 UHCI/SVGA 设备模拟器修复。
- 加固：关闭不必要的虚拟 USB/SVGA3D 图形加速；不运行不可信 guest；启用宿主侧虚拟机隔离与最小权限。
- 检测：`vmware-vmx` 在处理 UHCI/SVGA3D 时出现 `memcpy`/`rep movs` 访问违例崩溃、guest 大量创建着色器/surface（2400 级）或反复 surface copy 的异常行为可作为利用征兆。
- 边界：该链要求 guest 内先有内核执行权限，且依赖设备模拟器暴露给 guest；在禁用虚拟 USB/图形加速的环境不可直接套用。
