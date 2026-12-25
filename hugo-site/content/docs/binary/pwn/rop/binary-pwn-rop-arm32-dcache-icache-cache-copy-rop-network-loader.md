---
id: binary-pwn-rop-arm32-dcache-icache-cache-copy-rop-network-loader
title: 嵌入式 ARM32 栈溢出后无 NX 也执行不了栈上 shellcode：数据进 D-Cache、取指走 I-Cache，需 ROP 做 D-Cache→I-Cache 的复制/同步并分阶段载入网络 loader
type: scenario
domain: binary
path: binary/pwn/rop
technique: arm32-embedded-dcache-icache-rop-bootstrap-network-loader
tags:
- arm
- arm32
- embedded
- rop
- icache
- dcache
- cache-coherence
- shellcode
- firmware
- no-nx
- big-endian
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1444
  verified_at: '2026-12-20T23:46:31+08:00'
  notes: 已对照原文核对：ARM32 大端/ThreadX 平面内存模型无 ASLR、D-Cache/I-Cache 分离导致无 NX 也不能直接执行栈上 payload、三段式 bootstrapping（复制 D-Cache/I-Cache 的 ROP→解码加载网络 loader 的 shellcode→调试器经网络送达）与原文一致；原文未给 gadget/偏移，卡内已注明；卡内无厂商/型号/作者名。未实测。
url: /docs/binary/pwn/rop/binary-pwn-rop-arm32-dcache-icache-cache-copy-rop-network-loader/
draft: false
kb_aliases:
- ARM I-Cache D-Cache
- 无 NX 栈 shellcode 缓存不同步
- 复制 D-Cache 到 I-Cache 的 ROP
- 嵌入式缓存一致性 bootstrapping
- 网络 loader 引导 shellcode
- ARM32 栈上 shellcode 不可执行
---

## 一句话结论

在嵌入式 ARM（原文为 ARM32 大端、ThreadX、平面内存模型、无 ASLR）上，即使没有 NX 位，也不能把刚写入栈（D-Cache）的 shellcode 直接跳过去执行：接收/写入的数据落在 D-Cache，而取指走 I-Cache，两者不保证一致。原文的绕过办法是先走 bootstrapping：用 ROP 完成 D-Cache 到 I-Cache 的复制/同步，再由解码加载的“网络 loader” shellcode 从网络接收调试器（原文自建调试器）并加载——把“直接在栈上跑 shellcode”换成“先同步缓存、再分阶段载入”。

## 原理

- **I/D Cache 分离**：嵌入式 CPU 常把数据缓存（D-Cache）与指令缓存（I-Cache）分开。数据写入落在 D-Cache，CPU 取指只看 I-Cache；软件未做 cache 维护（clean/invalidate）时，刚写入的指令在取指视角下不存在，跳到栈上会执行旧指令或崩溃。
- **原文表述**（利用 gSOAP 栈溢出时）：嵌入式环境下 CPU 有许多缓存，“一个接收到的包会保存在 Data Cache (D-Cache) 中，而执行会在 Instruction Cache (I-Cache) 中执行。也就是说即使没有 NX 位支持，也不能直接从栈缓存中执行 payload，因为 CPU 执行的代码要经过 I-Cache”。
- **三段式 bootstrapping**（原文列为必须）：
  1. 能够复制 D-Cache 和 I-Cache 的 ROP（cache 维护/同步）；
  2. 解码并加载“调试器网络加载器”的 shellcode；
  3. 调试器会通过网络发送给加载器。
- **“无 NX + 无 ASLR”不等于能直接跑 shellcode**：原文固件是 ARM 32bit、Big Endian，ThreadX 平面内存模型（任务都在 kernel-mode、共享虚拟地址空间），虚拟地址固定、无 ASLR——这降低了 ROP 地址的难度，但 cache 一致性是独立的一道坎。
- 原文还提到“基于文件的加载器”思路：把 payload 与后续输入放在发送的传真文件里，利用全局变量里保存的文件描述符读取（见关联的传真卡）。

## 触发条件

- 目标为嵌入式 ARM 固件（原文 ARM32 大端），CPU 的 D-Cache/I-Cache 分离，软件未在写后做 cache 同步。
- 攻击者已有可控溢出/可控写，可在栈或可写内存布置数据并能发起 ROP。
- 目标无 ASLR（原文 ThreadX 平面内存模型、固定虚拟地址），便于固定地址布置链。
- 溢出后可通过网络（原文由网络加载）或文件描述符把后续 loader/调试器送达目标。

## 利用步骤

1. 确认平台特性：ARM32 大端、ThreadX 平面内存模型（共享地址空间、无 ASLR）；确认存在可控栈溢出。
2. 用溢出让 ROP 链占据返回地址：第一段做缓存维护——把 D-Cache 中写入的内容同步/复制到 I-Cache（原文称“能够复制 D-Cache 和 I-Cache 的 ROP”，如 cache clean/invalidate 类操作）。
3. 第二段解码并跳转“网络 loader”的 shellcode（可先用寄存器/分支 gadget 跳到已经对取指可见的 shellcode 区域）。
4. 网络 loader 等待并接收通过网络发来的调试器/下一阶段 payload，加载后执行。
5. 后续可任意读写内存、继续调试或利用（原文之后即用自建调试器读内存、定位功能函数）。
6. 若走文件路径：用全局 fd 的“基于文件的加载器”从传真临时文件里读入 payload/输入。

## PoC

原文只给出 bootstrapping 的三段思路，未给出该链的 gadget 偏移或代码。示意（非原文 PoC）：

```text
[stack overflow] -> ROP: cache clean/invalidate (D-Cache -> I-Cache)
                 -> jump shellcode: decode & load network loader
                 -> loader: recv(debugger/stage2) over network -> load & run
```

## 变体与关联

- 同主题不同架构/机制：[[binary-pwn-rop-mips32-shellcode-cache-coherence-sleep]]（MIPS32 用 ROP 调 sleep(1) 等 I/D cache 同步；本卡是 ARM32 的“复制 D-Cache 到 I-Cache 的 ROP” + 网络 loader）。
- 原文出现该限制的两条溢出：[[iot-protocol-printer-gsoap-xml-stack-overflow-cve-2017-9765-debug-entry]]、[[iot-protocol-printer-fax-t30-jpeg-dht-marker-stack-overflow-cve-2018-5924]]。
- 变体：cache 维护也可用平台指令/系统调用（cacheflush 类）、DMA 或内存屏障；目标有 MMU/TrustZone 或开 ASLR 时需另行适配。
- 边界：若平台硬件保持 I/D cache 一致或固件已代为维护，可跳过此步直接跳 shellcode。

## 检测与防御

- 固件：开启 NX（如硬件支持）、ASLR、栈 canary、PIE；用 MPU/MMU 对可写区域做 W^X。
- 对“无 NX”的嵌入式设备：根因仍在输入解析的溢出，应先修掉；并为可执行区域加隔离。
- 调试/研究：用调试器验证 cache 维护是否生效（原文用自建调试器做内存读写检查）。
