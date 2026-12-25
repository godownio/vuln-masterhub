---
id: ctf-reverse-crackme-cpuid-vendor-string-suffix-password
title: CrackMe 口令 = CPUID 厂商字符串 + 固定后缀：malloc 0xf、cpuid 取 EBX/EDX/ECX 经 shift_int_to_char 拆字节写入后 strcmp，不同 CPU 答案不同
type: scenario
domain: ctf
path: ctf/reverse
technique: crackme-cpuid-vendor-string-suffix-password
tags:
- ctf
- reverse
- crackme
- cpuid
- x86
- radare2
- vendor-string
- password-check
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1449
  verified_at: '2026-12-21T01:56:40+08:00'
  notes: 已对照原文 crackme08 小节核对：0x869 malloc(0xf)、cpuid 取 EBX/EDX/ECX、shift_int_to_char 按字节写入、'3'/'Q'/NUL 后缀、strcmp 校验与原文一致；原文作者本机答案 GenuineIntel3Q；卡内 Intel/AMD 寄存器十六进制值（0x756e6547 等）为标准 CPUID leaf 0 常数，系原文未列出的补充说明；dedup 除自身外唯一 related（self-inject-srand shellcode 0.8829）机制无关，其余 new，dedup_review 成立；原文无受影响版本；未实机复现。
url: /docs/ctf/reverse/ctf-reverse-crackme-cpuid-vendor-string-suffix-password/
draft: false
kb_aliases:
- cpuid 厂商字符串 密码
- GenuineIntel3Q
- CPUID vendor string crackme
- shift_int_to_char
- CPUID 口令 校验
- 不同 CPU 不同答案 crackme
---

## 一句话结论

CrackMe 在运行时执行 `cpuid`（leaf 0）取 12 字节 CPU 厂商字符串（Intel 为 `GenuineIntel`、AMD 为 `AuthenticAMD` 等），经 `shift_int_to_char` 把 EBX/EDX/ECX 三个双字逐字节写入 `malloc(0xf)` 的缓冲区，再拼上 `'3'`、`'Q'` 与 NUL 后 `strcmp` 比对输入：密码 = **本机 CPU 厂商字符串 + "3Q"**（Intel 机器上为 `GenuineIntel3Q`），不同 CPU 答案不同。

## 原理

- **CPUID leaf 0 返回厂商串**：`EAX=0` 执行 `cpuid` 后，EBX/EDX/ECX 各 4 字节按顺序拼成 12 字节 ASCII 厂商名（Intel `GenuineIntel`：EBX=0x756e6547、EDX=0x49656e69、ECX=0x6c65746e；AMD `AuthenticAMD`；其他供应商如 `Vortex86 SOC`、`CyrixInstead` 等）。
- **缓冲区布局**：main 在 0x869 处 `mov edi, 0xf; call sym.imp.malloc` 分配 15 字节；紧接 `cpuid` 后把三个寄存器传给 `sym.shift_int_to_char`——该函数把给定双字的第 1/2/3/4 字节按顺序写入内存，也就是把 cpuid 的寄存器拆成连续 12 字节字符串。
- **后缀与长度**：main 里另外写入 `'3'`、`'Q'` 与空字节：12 + 2 + 1 = 15，正好等于 malloc 大小——从长度即可反推「厂商串 + 2 字符后缀 + NUL」。
- **校验**：随后 `strcmp(输入, 缓冲区)`，通过后 `free`。因此这是一个与运行机器绑定的 crackme：换 CPU 厂商密码就变。

## 触发条件

- 二进制里出现 `cpuid` 指令 + `malloc(0xf)`/小缓冲区 + 相邻的短常量（如 `'3'`、`'Q'`）+ `strcmp` 校验输入；
- 运行在能正常返回厂商串的 x86 CPU 上（或在可设置 CPUID 厂商的虚拟化环境里）。

## 利用步骤

1. radare2：`aaa` 分析后在 main 中看到 `malloc(0xf)` 与 `cpuid`；看 `sym.shift_int_to_char` 确认是把双字按字节写入内存。
2. 注意 0xf = 12 + 2 + 1 与旁边的 `'3'`、`'Q'`、NUL 常量，推断缓冲内容 = 厂商串 + "3Q"。
3. 在本机（同 CPU）构造该串作答：Intel → `GenuineIntel3Q`；AMD → `AuthenticAMD3Q`。
4. 若换机验证，按目标 CPU 的厂商串重算（或直接用 cpuid 读取）。

## PoC

```python
# CPUID leaf 0 三个寄存器按 EBX→EDX→ECX 拼出 12 字节厂商串
vendor = {
    "intel": "GenuineIntel",
    "amd": "AuthenticAMD",
}[<本机厂商>]
print(vendor + "3Q")   # Intel 机器: GenuineIntel3Q
```

```c
// 等价的读法：leaf 0 后把小端 dword 按内存字节读出
// ebx=0x756e6547 edx=0x49656e69 ecx=0x6c65746e  -> "GenuineIntel"
```

## 变体与关联

- 关联：[[code-analysis-reverse-anti-debug-cpuid-hypervisor-bit-intel-model-gate]]（CPUID 反虚拟机：hypervisor 位 + GenuineIntel 型号白名单）、[[code-analysis-reverse-anti-debug-festi-vmware-backdoor-vpcext]]（CPUID 厂商串/后门端口做 VM 检测）。
- 变体：把 CPUID leaf 1 的 family/model、MAC 地址、磁盘序列号、`rdtsc` 等硬件特征拿来拼密码（机器绑定）；后缀长度/内容变化看 malloc 长度与邻近常量即可反推。
- 边界：虚拟机/模拟器可改 CPUID 厂商串（如 KVM 的 vendor 设置），换环境时答案随之变化；非 x86 无 `cpuid`（ARM 用 `midr_el1` 等）。

## 检测与防御（软件保护视角）

- CTF 视角：见 `cpuid` 先看寄存器如何被拆进缓冲、缓冲区大小与常量后缀，往往不用跑起来就能写出答案；答案依赖本机时在同 CPU 环境验证。
- 软件保护视角：用 CPUID 厂商串等硬件特征做口令只能做弱绑定（易被虚拟机/补丁伪造），且校验在本地可静态还原；许可校验应放服务端或用非对称签名。
