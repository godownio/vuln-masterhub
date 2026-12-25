---
id: mobile-ios-kernelcache-ios12-tagged-pointer-pac-decode
title: iOS 12 kernelcache 指针高位标签解码：重定位与 PAC 签名信息藏在指针未用高位，搜索 PACIA 定位重定位处理代码后还原偏移并注释签名方式
type: scenario
domain: mobile
path: mobile/ios
technique: ios12-kernelcache-tagged-pointer-pac-relocation-decode
tags:
- ios
- kernelcache
- pac
- aarch64
- relocation
- tagged-pointer
- ida
- idapython
- reverse-engineering
cve: []
severity: medium
confidence: low
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1424
  verified_at: '2026-12-20T12:49:44+08:00'
  notes: 已对照原文与图 1/图 2 核对；PACIA 搜索定位、高位标签注释格式与签名值、伪代码位测试常数（0x4000000000000000/0x1000000000000000/0x8000000000000000）与步进 (v14>>51)&0x7FF 均与图一致；原文未展开位域细节，置信度 low 适当
url: /docs/mobile/ios/mobile-ios-kernelcache-ios12-tagged-pointer-pac-decode/
draft: false
kb_aliases:
- iOS12 kernelcache 重定位
- kernelcache laundering
- kernelcache tagged pointer
- PACIA 搜索定位重定位代码
- 指针高位存 PAC 签名
- kernelcache 指针清洗
- 受保护指针虚函数表
---

## 一句话结论

iOS 12 kernelcache 启用了类似 userland `dyld_shared_cache` 的新重定位机制：受 ASLR 与 PAC 影响，指针的**未用高位**里存着重定位（rebase）信息与 PAC 签名信息（tagged pointer / laundering），所以不能像旧工具那样简单把高位剥掉（剥掉就丢失重定位与 PAC 信息）；在 kernelcache 中**搜索 `PACIA` 指令**即可快速定位 kernelcache 的重定位处理代码，逆向并按同样逻辑解码后，可把每个受保护指针还原为偏移并对「是否/如何签名」加上注释（如 `PACIA 0x3771 << 48 | ptr_addr & 0xFFFFFFFFFFFFF`），虚函数表等表项才能在 IDA 中正确解读。

## 原理

- **为什么指针不「干净」**：iOS 12 kernelcache 开启 ASLR 需要重定位其中指针；同时 ARMv8.3 的 PAC 要求一部分指针要带认证码。iOS 12 用了一种新的重定位机制，非常类似 userland 的 `dyld_shared_cache`：重定位信息与 PAC 信息被塞进指针未被地址使用的**高比特**里。前人（Brandon Azad 的 tagged_pointers.py）已直觉到这点并写了清理脚本，但不完整，很多指针没有被正确清理；而且「清理指针」本身会丢失重定位和 PAC 信息——因为这些信息就存在高位里。
- **如何定位解码代码**：在 kernelcache 中搜索 `PACIA` 指令，可迅速找到 kernelcache 和 `dyld_shared_cache` 的重定位处理代码（带 PAC 签名的指针必须经该例程处理）。
- **解码后的形态**：自动化脚本重新实现了该重定位代码，为每个指针自动注释「是否以及如何签名」并转换成偏移。图 2 的 IDA 数据视图中，虚表条目被注释为例如 `PACIA 0x3771 << 48 | ptr_addr & 0xFFFFFFFFFFFFF`——低 52 位掩码（`0xFFFFFFFFFFFFF`）得到指针地址本体，高 16 位（`<< 48` 部分）给出 PACIA 的签名信息；不同条目签名值不同（图 2 可见 `PACIA 0x3771`、`PACIA 0x56B7`、`PACIA 0xBAA2`、`PACIA 0x3607`、`PACIA 0x2E4A`、`PACIA 0x3A87`、`PACIA 0x89A9`、`PACIA 0xFFFC`、`PACIA 0xFC74`、`PACIA 0x5635` 等，注释格式均为 `PACIA <值> << 48 | ptr_addr & 0xFFFFFFFFFFFFF`）。
- **重定位例程的可见逻辑（图 1 的 Hex-Rays 伪代码，原文未展开解释）**：循环读入表项 `v14` 后按位判断——测试 `0x4000000000000000`、`0x1000000000000000`、`0x8000000000000000` 等高位的标志；`(v14 >> 49) & 3` 得到 2 位取值并分支到 `PACIB` / `PACDA` / `PACDB` / `PACIA`（`__asm` 内可见 `PACIB X2, X0`、`PACDA X3, X0`、`PACDB X4, X0`、`PACIA X17, X0`）；目标地址由 `kernel_base + (unsigned int)v14`（低 32 位偏移）得到；重新拼装时用 `v13 & 0xFFFFFFFFFFFFF | ((unsigned __int16)(v14 >> 32) << 48)` 类似的高位搬运；步进量 `(v14 >> 51) & 0x7FF`。这证明高位既承载 PAC 类型/签名，也承载重定位（偏移/计数）信息。
- **原文口径**：作者认为该机制「并不是很有趣、代码不需说明」，`dyld_shared_cache` 部分与 kernelcache 非常相似、留给读者练习；具体解码脚本见原文插件仓库。

## 触发条件

- 分析 iOS 12（尤其 A12/ARMv8.3 PAC）kernelcache：在 IDA 中加载后看到指针/虚表引用异常，或使用旧的 tagged pointer 清理脚本得到不完整结果。
- 手头工具把指针高位直接清除（会丢重定位与 PAC 信息），需要按 iOS 12 的新机制解码。
- 需要 IDAPython（或等价脚本）在加载后批量处理指针并加注释。

## 利用步骤

1. 取得 iOS 12 kernelcache（解压后）并在 IDA 中加载；同时需要能反编译 PAC 指令的 IDA 环境（见关联卡）。
2. 在 kernelcache 中搜索 `PACIA` 指令，定位重定位处理代码。
3. 逆向该例程（图 1 伪代码给出位标志测试、`(v14 >> 49) & 3` 的 PAC 类型分支、`kernel_base + 低 32 位`、`(v14 >> 51) & 0x7FF` 步进等线索）。
4. 用 IDAPython 按同样逻辑解码指针：从高位取出 PAC/重定位信息，低位（`& 0xFFFFFFFFFFFFF`）作为地址/偏移；对每个指针自动加注释（是否签名、签名方式、还原出的偏移），把指针改成偏移形式。
5. 重新查看虚表等结构（图 2）：条目应显示为带 `PACIA/PACIB ... << 48 | ptr_addr & 0xFFFFFFFFFFFFF` 注释的正确目标。
6. `dyld_shared_cache` 同法处理（机制与 kernelcache 非常相似）。

## PoC

无独立 PoC（原文未贴出解码实现，仅给出插件与两张截图）。可用的形态示例（图 2 注释）：

```text
const:FFFF...71230 DQ sub_FFFF...D9F58 ; PACIA 0x3771 << 48 | ptr_addr & 0xFFFFFFFFFFFFF
const:FFFF...71240 DQ loc_FFFF...2D8   ; PACIA 0xBAA2 << 48 | ptr_addr & 0xFFFFFFFFFFFFF
const:FFFF...71250 DQ loc_FFFF...288   ; PACIA 0x2E4A << 48 | ptr_addr & 0xFFFFFFFFFFFFF
```

说明：低 52 位为指针地址（`& 0xFFFFFFFFFFFFF`），高位为 PACIA 签名值（`<< 48` 部分，随条目变化）。

## 变体与关联

- 关联：[[mobile-ios-kernelcache-ksymbol-locate-joker-lzssdec-ida]]（iOS kernelcache 在 IDA 中定位 ksymbol 的另一分析场景）、[[binary-pwn-arm64-pac-function-pointer-signing-oracle]]（PAC 指针签名攻击原理）、[[tools-ida-hexrays-new-insn-hlt-feature-bits-hidden-operand]]（同文另一卡：让 Hex-Rays 正确反编译 PAC 指令，否则图 1 这类伪代码中 PAC 指令会丢操作数）。
- 边界：原文未给出位域完整定义；图 1 伪代码中的位测试/分支只是局部证据，具体位含义（哪些位是签名、哪些是重定位/计数）需按实际固件与插件核对；`dyld_shared_cache` 部分原文留给读者；本卡 confidence 低。

## 检测与防御

- 这是分析侧技巧，不是攻击；防御视角：PAC 与指针高位标签提高了静态剥离/伪造指针的难度，使 kernelcache 分析工具必须跟上新格式。
- 分析侧注意：不要对 iOS 12 指针直接做高位清理（会丢失重定位与 PAC 信息）；以 `PACIA` 搜索定位处理代码后按同一逻辑解码，并对解析结果做抽样验证（虚表目标是否可反引用）。
