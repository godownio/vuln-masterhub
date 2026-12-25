---
id: mobile-ios-kernelcache-ksymbol-locate-joker-lzssdec-ida
title: iOS 内核漏洞 PoC 跨设备适配：joker 转储符号 + lzssdec 解密 kernelcache，IDA 按语义特征与已知符号相对偏移定位 ksymbol/gadget 地址
type: scenario
domain: mobile
path: mobile/ios
technique: ios-kernelcache-ksymbol-hunt-joker-lzssdec-ida
tags:
- ios
- kernel
- kernelcache
- symbols
- ida
- gadget
- exploit-development
- reverse
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1292
  verified_at: '2026-12-15T06:08:06+08:00'
  notes: 已对照原文与 6 张截图核对：joker -j -m、0xFFCFFAEDFE 偏移 435 + lzssdec、switch case 49、VALID_LINK_REGISTER 与 X21_JOP_GADGET 差 0x28、iPad4,4 分支均与原文一致；未在真机复现。
url: /docs/mobile/ios/mobile-ios-kernelcache-ksymbol-locate-joker-lzssdec-ida/
draft: false
kb_aliases:
- iOS kernel symbol hunting
- kernelcache 符号定位
- ksymbol 地址查找
- symbols.h 适配新设备
- joker 转储符号
- lzssdec 解密 kernelcache
- X21 JOP gadget
---

## 一句话结论

拿到一份只给少数设备硬编码了内核符号表（symbols.h 的 ksymbols_<device> 数组）的 iOS 内核漏洞 PoC，要把它跑在自己的设备上：从 ipsw.me 下载目标设备固件取出 kernelcache，用 joker 转储符号地址、lzssdec 解密 kernelcache 后在 IDA 里按各 ksymbol 的语义特征（`_kalloc_external` 函数内 RET、`_data` 段 +0x6000、字符串引用处 switch case 49、`MOV X21, X0` 指令等）逐一找出地址，找不到的符号用 symbols.h 里已知符号的相对偏移（如 VALID_LINK_REGISTER 与 X21_JOP_GADGET 仅差 0x28 字节）在 IDA 中 `KNOWN_ADDRESS + 偏移` 附近比对同型指令反推；最后在 PoC 里按 `u.machine` 加设备分支挂上新符号数组即可触发漏洞。

## 原理

- **符号表按设备硬编码**：iOS 内核漏洞 PoC（如 Project Zero 公开的 IOSurfaceRootUserClient 双重释放 PoC，涉及 CVE-2016-7612/CVE-2016-7633）把用到的内核符号/gadget 地址按设备型号写死在 `symbols.h` 的 `ksymbols_<device>` 数组里；地址由设备的具体 kernelcache 决定，换设备不重定位符号就无法触发。
- **ksymbol 是语义名而非真实符号**：`enum ksymbol` 列出的是一组“语义槽位”——如 KSYMBOL_OSARRAY_GET_META_CLASS、KSYMBOL_KALLOC_EXTERNAL、KSYMBOL_KFREE、KSYMBOL_RET、KSYMBOL_OSSERIALIZER_SERIALIZE、KSYMBOL_KPRINTF、KSYMBOL_UUID_COPY、KSYMBOL_CPU_DATA_ENTRIES、KSYMBOL_VALID_LINK_REGISTER、KSYMBOL_X21_JOP_GADGET、KSYMBOL_EXCEPTION_RETURN、KSYMBOL_THREAD_EXCEPTION_RETURN、KSYMBOL_SET_MDSCR_EL1_GADGET、KSYMBOL_WRITE_SYSCALL_ENTRYPOINT、KSYMBOL_EL1_HW_BP_INFINITE_LOOP、KSYMBOL_SLEH_SYNC_EPILOG——需按其在内核里实际的代码/数据形态识别。
- **kernelcache 需先解密**：kernelcache 以 0xFFCFFAEDFE（ARM64 Mach-O 头）标示起点且经 LZSS 压缩；在 hex editor 中找到该头偏移（示例 435），用 lzssdec 从该偏移解压出明文 kernelcache，IDA 才能加载分析。
- **为什么能靠偏移推**：同一源码/工具链编译出的 kernelcache 内，相邻符号与 gadget 的相对距离稳定；已定位符号之间的偏移差可比对验证，于是用已知锚点符号 + 差值即可猜出未知符号的位置，再到 IDA 中核对其指令形态。
- **接入 PoC**：PoC 用 `uname().machine`（如 `iPad4,4`）判断设备，新增 `else if (strstr(u.machine, "...")) { symbols = ksymbols_...; have_syms = 1; }` 分支后整条漏洞链即复用。

## 触发条件

- 手上有公开 iOS 内核漏洞 PoC（含 `symbols.h` 中枚举的 ksymbol 列表与若干设备的 ksymbols 数组），但目标设备型号/iOS 版本没有现成符号表。
- 能从 ipsw.me 下载目标设备/版本固件并解压出 kernelcache。
- 可用 joker（newosxbook）转储 Mach-O 符号、lzssdec 解密 kernelcache、IDA Pro 反汇编 ARM64。
- PoC 的漏洞链与目标 iOS 版本兼容（同一大版本系列），只需符号对齐。

## 利用步骤

1. 在 ipsw.me 下载目标设备对应 iOS 版本的 `.ipsw`，解压取 kernelcache。
2. 用 joker 转储符号：`joker -j -m <kernelcache>`，得到可直接取值的符号地址（KSYMBOL_KALLOC_EXTERNAL、KSYMBOL_KFREE、KSYMBOL_OSSERIALIZER_SERIALIZE、KSYMBOL_KPRINTF、KSYMBOL_UUID_COPY 以及各 `..._GET_META_CLASS` 等）。
3. 解密 kernelcache：hex editor 中搜 `0xFFCFFAEDFE` 并记下字节偏移（示例 0x1B3=435）；编译 lzssdec（`g++ -o lzssdec lzssdec.cpp`）；`./lzssdec -o 435 < kernelcache > kernelcache.dec`。
4. IDA 载入明文 kernelcache，按语义定位 ksymbol：
   - `KSYMBOL_RET`：跳到已知 `_kalloc_external` 地址，在同一函数内找 `RET` 指令；
   - `KSYMBOL_CPU_DATA_ENTRIES`：`Jump to Segment` 到 `_data` 段开头，加 `0x6000`；
   - `KSYMBOL_EL1_HW_BP_INFINITE_LOOP` / `KSYMBOL_SLEH_SYNC_EPILOG`：Shift+F12 字符串窗口搜字符串并双击看引用——前者在 `switch case 49` 分支（`AND W8, W20, #0x3F; CMP W8, #0x22; B.NE ...`）处取地址；后者是字符串引用下方第一个 `LDP` 指令；
   - `KSYMBOL_X21_JOP_GADGET`：IDA 搜索指令 `MOV X21, X0`。
5. 剩下难找的符号：比对 symbols.h 内已找到地址间的偏移差，确认差值一致；再用已知符号 + 偏移猜测（示例 VALID_LINK_REGISTER `0xFFFFFFF00709818C` 与 X21_JOP_GADGET `0xFFFFFFF007098164` 相距 0x28）记下 `KNOWN_ADDRESS + offset`，在 IDA 跳到该附近按手写整理的各符号指令特征（如 `STR x29, x30` 保存 LR、`MSR ..., MRS ...` 异常返回、`LDR x8, [x8]` 等）找同型指令确认。
6. 在 PoC 中增加设备分支并打印符号，编译运行验证漏洞触发：

```c
} else if (strstr(u.machine, "iPad4,4")) {   // iPad Mini 2 WiFi
    printf("this is iPad Mini 2 WiFi, should work!\n");
    symbols = ksymbols_ipad_mini_2_wifi_15b202;
    have_syms = 1;
}
```

7. 运行 PoC（如 syscall breakpoint handler 命中 `=== in break-point ===`、syscall returned、monitor exited）说明漏洞链在新设备上成功触发。

## PoC

无独立 PoC（本文是符号定位流程）。关键命令与片段：

```text
joker -j -m kernelcache                 # 转储符号地址
# hex editor 搜 0xFFCFFAEDFE 得偏移（示例 435）
g++ -o lzssdec lzssdec.cpp
./lzssdec -o 435 < kernelcache > kernelcache.dec
```

```c
/* symbols.h 片段：相邻符号差 0x28 */
0xFFFFFFF00709818C, // KSYMBOL_VALID_LINK_REGISTER
0xFFFFFFF007098164, // KSYMBOL_X21_JOP_GADGET
```

## 变体与关联

- 找不到全部符号时：优先锚定带特征字符串/特征指令的符号（`MOV X21, X0`、switch case 49、字符串引用后 LDP），再以已知符号地址差外推其余 ksymbol，最后照手写特征表逐条核对指令。
- 关联：[[mobile-ios-voucher-swap-mach-voucher-refcount-uaf-tfp0]]（另一条 iOS 内核提权链，Mach voucher UAF 获取 tfp0 内核读写）。
- 边界：目标 iOS 版本与 PoC 漏洞链不兼容、内核符号语义形态变化（PAC/新 gadget）或设备无公开 kernelcache 时方法不适用。

## 检测与防御

- 防御：及时升级 iOS 修补内核漏洞；Apple 的 kernelcache 有 KASLR/PAC/KTRR 等缓解，符号位置随版本变化，但符号定位本身说明“硬编码 gadget 的 PoC 适配成本低”，需保证漏洞已修。
- 检测/研究视角：kernelcache 解密与符号比对应仅用于漏洞复现、漏洞验证；跟踪设备固件版本更新与漏洞修补。
