---
id: binary-pwn-kernel-macos-airport-brcmnic-offload-ndp-count-oob-read-kaslr-leak
title: macOS Broadcom AirPort kext setOFFLOAD_NDP 计数未校验：经 ol_nd_hostip 属性回读越界栈数据，泄 io80211 基址与 KASLR slide
type: scenario
domain: binary
path: binary/pwn/kernel
technique: macos-airport-brcmnic-setoffload-ndp-count-oob-stack-read-kaslr-leak
tags:
- macos
- kernel
- kext
- airport
- broadcom
- ioctl
- oob-read
- info-leak
- kaslr
- stack-leak
cve:
- CVE-2018-4338
affected_versions: macOS 10.13 及之前版本（原文：PoC 应该适用于 macOS 10.13 及之前的版本）
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1409
  verified_at: '2026-12-20T06:27:42+08:00'
  notes: 已对照原文与 5 张截图核对调用链、setOFFLOAD_NDP 计数未校验循环、inp+0x68 返回地址、ol_nd_hostip 属性回读与 io80211_base/kslide 输出；原文未给 PoC 源码，卡内调用骨架为示意；affected_versions 取自原文 macOS 10.13 及之前表述；未实测
url: /docs/binary/pwn/kernel/binary-pwn-kernel-macos-airport-brcmnic-offload-ndp-count-oob-read-kaslr-leak/
draft: false
kb_aliases:
- AirPort kext 信息泄露
- setOFFLOAD_NDP 栈越界读
- ol_nd_hostip 属性泄露
- getOFFLOAD_NDP 内核地址泄露
- Apple80211 ioctl KASLR leak
- Broadcom BrcmNIC 信息泄露
---

## 一句话结论

macOS 的 Broadcom Wi-Fi 驱动 `AirPort_BrcmNIC.kext` 在处理 `setOFFLOAD_NDP` 时，直接按用户输入结构体里的计数 `*(inp+4)` 循环 16 字节拷贝（`inp + 0x10*v7 + 8` → `ol_nd_hostip` 属性）而不校验其与 0x48 字节栈缓冲区 `inp` 的边界；把计数设大（如 0x8）后循环越过 `inp`，读到 `inp+0x68` 处的栈上返回地址等内核指针并写入 `ol_nd_hostip`，再用 `getOFFLOAD_NDP` 读回该属性即可把内核栈数据带回用户态，从泄露的 kext/内核指针算出 `io80211` 基址与 KASLR slide。

## 原理

- **触发路径**：用户态经私有框架 `/System/Library/PrivateFrameworks/Apple80211.framework/Apple80211`（dlsym 取 `Apple80211Open`、`Apple80211BindToInterface`、`Apple80211Close`）打开并绑定 Wi-Fi 接口（如 en1），再 `ioctl` → `IO80211Controller::apple80211_ioctl` → `apple80211_ioctl_set`/`apple80211_ioctl_get` → `setOffloadNdp`/`getOffloadNdp` → `AirPort_BrcmNIC::setOFFLOAD_NDP`/`getOFFLOAD_NDP`；仅 Wi-Fi 处于开启状态时可用。
- **输入复制**：`setOffloadNdp` 中 `inp` 是内核栈局部变量，经 `IO80211Controller::copyIn(this, user_var, &inp, 0x48ULL)` 从用户结构体拷入 0x48 字节后，调用 `apple80211VirtualRequestIoctl`/`apple80211RequestIoctl`（反编译中为 `0x802869C8, 192, v5, &inp`）进入 `setOFFLOAD_NDP`；用户可控字段包括计数 `*(inp+4)`。
- **未校验计数导致越界栈读**：`AirPort_BrcmNIC::setOFFLOAD_NDP` 里 `do { (* (*a1 + 0xDF0LL))(a1, "ol_nd_hostip", 0LL, 0LL, inp + 0x10LL * v7++ + 8, 16LL, 1LL, 0LL); } while ( v7 < *(inp + 4) );` —— 每次把 `inp + 0x10*v7 + 8` 处的 16 字节写入/追加到 `ol_nd_hostip` 属性，循环次数只由 `*(inp+4)` 决定，没有和 0x48 字节的 `inp` 大小做边界校验；`v7=0..5` 仍在结构体内，`v7=6` 时源地址为 `inp+0x68`，已越过 `inp` 到达栈上的返回地址等数据（原文：返回地址是 `inp + 0x68`，循环运行七次即可被保存）。
- **回读通道**：写入 `ol_nd_hostip` 的内容（含越界读到的栈值）可由 `getOFFLOAD_NDP`/`getOffloadNdp` 路径读回用户态，从而把内核栈上的返回地址、指针等以 16 字节块形式泄露；原文提到 `ol_nd_hostip` 变量/属性可存最多 0x40 字节、值为 0 时可以被修正/覆盖，因此可反复写读收集越界块。
- **KASLR 绕过**：泄露的 16 字节块中出现 kext/内核指针（PoC 输出示例 `A1 53 79 9D 7F FF FF FF` → `0xFFFFFF7F9D7953A1`），结合对应内核版本的已知符号偏移即可算出 `io80211_base` 与 `kslide`（示例输出 `kslide : 0x1BBF3000`）；此原语本身不直接执行代码，需与另一个内核漏洞配合完成内核代码执行。

## 触发条件

- 目标为 macOS（原文称 PoC 应该适用于 macOS 10.13 及之前的版本），Wi-Fi 处于开启状态；若被关闭可先用脚本调用 Apple80211 私有框架打开。
- 存在存在漏洞的 `AirPort.BrcmNIC.kext`（Broadcom AirPort 驱动），普通用户可访问 Apple80211 私有框架并对 Wi-Fi 接口（如 en1）发起 ioctl。
- 能触发 `setOFFLOAD_NDP`（传入 0x48 字节用户结构体，计数 `*(inp+4)` 可设为超过结构体容纳的条目数）并能走 `getOFFLOAD_NDP` 读回 `ol_nd_hostip` 属性。
- 需知道目标内核/kext 对应符号偏移，才能把泄露指针换算成 io80211 基址与 KASLR slide；单独使用只是信息泄露原语。

## 利用步骤

1. 确保 Wi-Fi 开启；`dlopen`/dlsym `/System/Library/PrivateFrameworks/Apple80211.framework/Apple80211` 中的 `Apple80211Open`、`Apple80211BindToInterface`（绑定 en1 等 Wi-Fi 接口），准备 `Apple80211Close` 收尾。
2. 构造 `setOFFLOAD_NDP` 的输入结构体：总长 0x48 字节，把计数 `*(inp+4)` 设大（PoC 输出 `p[1] = 0x8`），使 `do...while (v7 < *(inp+4))` 循环越过 `inp` 缓冲区（`v7=6` 起读到 `inp+0x68` 的返回地址等栈数据）。
3. 发 set 方向 ioctl（Apple80211 → IO80211Controller::apple80211_ioctl → setOffloadNdp → AirPort_BrcmNIC::setOFFLOAD_NDP）把越界 16 字节块写入 `ol_nd_hostip` 属性；再发 get 方向 ioctl 触发 `getOFFLOAD_NDP`/`getOffloadNdp`，把属性内容读回用户缓冲区（PoC 输出 `set Result : 0`、`get Result : 0` 与 hexdump）。
4. 在 hexdump 中定位指向 kext/内核的指针（如 `0xFFFFFF7F9D7953A1`），减去对应内核版本已知的符号偏移得到 `io80211_base` 与 `kslide`（示例 `kslide : 0x1BBF3000`）。
5. 把得到的 slide 用于同一利用链的另一个内核漏洞（或其它需要绕过 KASLR 的步骤），最终达到内核代码执行。

## PoC

原文未给完整 PoC 源码，仅给出思路与 PoC 运行输出；按原文整理的调用骨架（示意，非原文代码）：

```c
// 示意：通过 Apple80211 私有框架打开并绑定 Wi-Fi 接口
void *fw = dlopen("/System/Library/PrivateFrameworks/Apple80211.framework/Apple80211", RTLD_NOW);
Apple80211Open_t pOpen = dlsym(fw, "Apple80211Open");
Apple80211BindToInterface_t pBind = dlsym(fw, "Apple80211BindToInterface");
pOpen(&apple80211);
pBind(apple80211, "en1");

// 0x48 字节输入结构：计数 *(inp+4)（PoC 打印 p[1]）设为 0x8，令拷贝循环越过 inp
// 先发 setOFFLOAD_NDP，再发 getOFFLOAD_NDP 把 ol_nd_hostip 属性读回 leakbuf
```

原文 PoC 输出（Darwin Kernel Version 17.4.0）：

```
[+]Prepare
infname: en1
p[1] = 0x8
set Result : 0
get Result : 0
01 00 00 00 04 00 00 00 A1 53 79 9D 7F FF FF FF
00 80 00 B9 81 FF FF FF E8 BA 71 0A 92 FF FF FF
90 B9 71 0A 92 FF FF FF B6 7D 79 9D 7F FF FF FF
0C 7D 79 9D 01 00 00 00 00 80 00 B9 81 FF FF FF
C8 69 28 80 00 00 00 00
[+] io80211_base : 0xFFFFFF7F9D743000
[+] kslide : 0x1BBF3000
```

（末两行为原文截图中的 `io80211_base` 与 `kslide` 打印；具体数值随目标内核版本/加载基址变化。）

## 变体与关联

- 关联：[[binary-pwn-kernel-macos-sip-disable-boot-args-csractiveconfig-kaslr-stack-backtrace]]（macOS kASLR slide 的另一来源：ring-0 下沿 rbp 帧链读栈回溯中的 spec_ioctl；本卡是无代码执行时靠 kext ioctl 越界读泄露栈）。
- 关联：[[binary-pwn-kernel-macos-virtualbox-vboxdrv-ioctl-ldr-load-pfnmoduleinit-ring0-code-exec]]（macOS 第三方 kext ioctl 的 ring-0 代码执行，可与 KASLR 泄露配套）。
- 关联：[[binary-pwn-kernel-ioctl-maxbuffer-stack-read-leak-rop-commit-creds]]、[[binary-pwn-kernel-ioctl-global-length-oob-read-flag]]（内核模块 ioctl 越界读泄露栈/canary/flag 的同类；本卡为 macOS Broadcom AirPort kext 计数未校验 + 属性回读）。
- 变体：越界读通道可换成其它「未校验计数/长度的属性 set 后再 get」组合；泄露目标可为返回地址、kext 指针或堆指针。
- 边界：需 Wi-Fi 开启并绑定接口；仅信息泄露、不能直接代码执行；原文称适用于 macOS 10.13 及之前版本，补丁后版本需重新核对；基址换算依赖对应内核版本的符号偏移。

## 检测与防御

- 修复：在 `setOFFLOAD_NDP` 中按输入结构体大小（0x48 字节）校验 `*(inp+4)` 计数上限，并在属性 set/get 路径做边界检查；升级到含补丁的 macOS。
- 加固：不必时不开启 Wi-Fi；限制用户态对 Apple80211 私有框架的访问；对 kext 的 ioctl 入口做参数校验与模糊测试。
- 检测：监控对 Apple80211 私有框架的 dlsym/ioctl 调用与异常大的 OFFLOAD_NDP 计数；关注向 `ol_nd_hostip` 属性写入/读出超长块或内核指针模式。
