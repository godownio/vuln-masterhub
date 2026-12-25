---
id: binary-pwn-sandbox-escape-vmware-guestrpc-backdoor-channel-command
title: VMware Workstation GuestRPC 后门通道：从 guest 经 backdoor 端口驱动 vmware-vmx 执行宿主命令
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: vmware-guestrpc-backdoor-channel-host-command
tags:
- vmware
- virtualization
- escape
- guestrpc
- backdoor
- vmware-vmx
- sandbox-escape
- pwn
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1209
  verified_at: '2026-12-14T03:22:00+08:00'
  notes: 已对照原文与14张图片核对：backdoor 端口与 GuestRPC 子命令序列、BinDiff 0x16E220 相似度0.99、余数3触发 system、宿主弹计算器截图均一致
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-vmware-guestrpc-backdoor-channel-command/
draft: false
kb_aliases:
- VMware GuestRPC 逃逸
- VMware backdoor 端口利用
- vmware-vmx 后门
- GuestRPC channel 协议
- info-set guestinfo 后门触发
---

## 一句话结论

VMware 在 hypervisor 中实现了 backdoor I/O 端口（magic `0x564D5868`、端口 `0x5658`），guest 用户态即可用 IN/OUT 触发并走 GuestRPC 通道与宿主 `vmware-vmx` 通信；当 `vmware-vmx` 的 GuestRPC 处理函数被补丁/植入后门（本例为 Receive reply data 分支在剩余长度恰为 3 时直接 `system(缓冲区指针)`）时，guest 可构造 RPC 序列让宿主执行任意命令，完成虚拟机逃逸。本文用 BinDiff 对比原版与 patch 后的 `vmware-vmx` 定位后门函数，再用 `info-set guestinfo.b ;<cmd> &` + `info-get guestinfo.b` 触发。

## 原理

- **backdoor 端口**：guest 执行 `mov eax,0x564D5868; mov cx,cmd; mov dx,0x5658; in/out` 时，特权 IN/OUT 被 hypervisor 拦截用于与宿主通信；在 VMware 中 guest 用户态即可使用，在物理机上会触发异常。本文用 `out` 写参数、`in` 取返回值。
- **GuestRPC 通道**：子命令编码在 ECX 高 16 位，低 16 位 `0x1e` 为 BDOOR_CMD_MESSAGE——打开通道（`0x1e`）、发送长度（`0x0001001e`）、发送数据（`0x0002001e`）、接收回复长度（`0x0003001e`）、接收回复数据（`0x0004001e`）、结束接收（`0x0005001e`）、关闭通道（`0x0006001e`）。按此序列即可在 guest 内实现完整 RPC 调用。
- **后门点**：patch 后的 `vmware-vmx` GuestRPC 处理函数（本例 0x16E220）在 subcommand=4（Receive reply data）分支中，当剩余长度 `v41 == 3` 时，把回复缓冲区指针 `[rbx+0x38]` 直接传给 `system()`；正常逻辑此时应把数据拷回 guest。
- **触发技巧**：发送的命令长度取 4 的整数倍，使接收阶段每轮减 4 后最终余数为 3；先用 `info-set guestinfo.b ;/usr/bin/xcalc &` 把命令存进 guestinfo，再用 `info-get guestinfo.b` 取回，取回的数据在接收回复时进入 `system()`，宿主执行 `1 ;/usr/bin/xcalc &`（前缀 `1 ` 为 RPC 回包头部）。
- **BinDiff 定位**：安装与原文件同版本的 Workstation（本例 15.5.0），用 BinDiff 比较原版与 patch 后的 `vmware-vmx`，只有 0x16E220 相似度为 0.99，patch 区域被 nop 后替换为 `call system`。

## 触发条件

- guest 运行在 VMware Workstation 中，且 `vmware-vmx` 被植入/补丁引入后门（本例为挑战提供的 patch 文件；原版无此行为）。
- guest 内用户态可执行 backdoor 端口的 IN/OUT（VMware 下成立；需用内联汇编避免编译器优化）。
- 命令长度可控为 4 的倍数，且可使用 `info-set`/`info-get guestinfo` 等 GuestRPC 命令。
- 宿主 `vmware-vmx` 进程可执行 system（未受限）。

## 利用步骤

1. 确认环境：guest 中运行 backdoor 端口探测（`in eax,dx` 返回 `VMXh`）；准备 guest 到宿主可传递文件的通道。
2. 获取原版安装包（同版本 bundle），提取 `/usr/lib/vmware/bin/vmware-vmx` 原文件；与目标 patch 后文件做 BinDiff（IDA 打开原文件保存 idb，再对 patch 文件运行 BinDiff 插件，或用 BinDiff 打开 .BinDiff 结果）。
3. 找到相似度异常函数（本例 0x16E220），对比 primary/secondary：patch 区域为 nop + `call system`，确认 subcommand=4、剩余长度 `== 3` 的触发条件。
4. 在 guest 内实现 GuestRPC 调用封装（open/set_len/send/recv_len/recv_data/finish/close），全部通过 backdoor 端口内联汇编完成。
5. 发送 `info-set guestinfo.b ;<命令> &`（长度补足到 4 的倍数），再发送 `info-get guestinfo.b`；接收回复数据时触发 system，命令在宿主执行。
6. 调试：宿主 gdb attach `vmware-vmx`，关闭 ASLR，在 `base+0x16e60c` 下断，观察 `[rbx+0x30]` 每轮减 4、最终余数为 3，确认 `$rdi` 指向命令串。

## PoC

```c
// backdoor 端口单次调用：ecx 高 16 位为 GuestRPC 子命令，低 16 位 0x1e 为 BDOOR_CMD_MESSAGE
static void bdoor(uint32_t *ret, uint32_t ebx, uint32_t ecx) {
    asm volatile(
        "movl $0x564d5868, %%eax\n\t"
        "movl %1, %%ebx\n\t"
        "movl %2, %%ecx\n\t"
        "movw $0x5658, %%dx\n\t"
        "out %%eax, %%dx\n\t"
        "movl %%ecx, %0"
        : "=m"(*ret) : "r"(ebx), "r"(ecx) : "rax", "rbx", "rcx", "rdx", "memory");
}

// 按序调用：open(0x1e) -> set_len(0x0001001e) -> send(0x0002001e)
// -> recv_len(0x0003001e) -> recv_data(0x0004001e) -> finish(0x0005001e) -> close(0x0006001e)
char *s1 = "info-set guestinfo.b ;/usr/bin/xcalc &"; // 长度补到 4 的倍数
char *s2 = "info-get guestinfo.b";
```

（完整收发封装见原文 exp；关键点是命令长度为 4 的倍数，使 Receive reply data 阶段最终剩余长度为 3。）

## 变体与关联

- 同一 backdoor 端口用于反调试/反虚拟机检测的用法见 [[code-analysis-reverse-anti-debug-festi-vmware-backdoor-vpcext]]；本卡聚焦 GuestRPC 通道协议与后门触发。
- BinDiff 补丁对比方法参见 [[code-analysis-reverse-windows-legit-dll-modification-bindiff]] 等；本卡把"定位 patch 函数"与"GuestRPC 触发"串成完整逃逸链。
- 变体：真实 VMware 漏洞（拖拽/复制、vmx 设备等）同样经 GuestRPC 入口；本卡的后门是人为植入，但协议实现与触发手法可迁移到对 `vmware-vmx` 其他 RPC 处理分支的研究。
- 边界：原版 `vmware-vmx` 无该后门；补丁版本/偏移不同需重新定位；guest 无命令执行权限或长度不可控时难以满足余数条件。

## 检测与防御

- 防御：使用官方签名/校验的 `vmware-vmx`，避免运行来路不明的 patch 版本；校验二进制哈希与签名；对 hypervisor 主机限制 guest 工具通道。
- 检测：将 `vmware-vmx` 与官方版本做哈希/BinDiff 比对发现代码篡改；宿主进程异常执行 shell/计算器；guest 内高频 backdoor 端口调用与异常 GuestRPC 流量。
