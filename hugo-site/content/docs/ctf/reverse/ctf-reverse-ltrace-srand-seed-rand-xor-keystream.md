---
id: ctf-reverse-ltrace-srand-seed-rand-xor-keystream
title: ltrace 截获 srand 种子：复现 glibc rand()%127 密钥流逆异或校验
type: scenario
domain: ctf
path: ctf/reverse
technique: ltrace-srand-seed-rand-xor-keystream
tags:
- ctf
- reverse
- ltrace
- srand
- rand
- xor
- glibc
- dynamic-analysis
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1094
  verified_at: '2026-12-12T22:12:31+08:00'
  notes: 已对照原文与图核对：ltrace -e srand截获3021285795、自定义MD5算种子后srand、input[i]=target[i]^(rand()%127)、ctypes复现序列均一致；未复现
url: /docs/ctf/reverse/ctf-reverse-ltrace-srand-seed-rand-xor-keystream/
draft: false
kb_aliases:
- ltrace 抓 srand
- srand 种子动态截获
- rand()%127 异或
- libc rand 复现密钥流
- ctypes 调 srand/rand
---

## 一句话结论

当二进制先用一段自研算法（如自定义 MD5）算出种子再 `srand(seed)`、随后用 `rand() % 127` 逐字节异或输入并与目标数组比较时，无需逆推种子生成算法：`ltrace -e srand ./target` 会直接打印运行时种子，用同版本 libc 的 `srand/rand` 复现同一序列，与目标数组异或即得正确输入。

## 原理

- **glibc 的 `rand()` 由种子完全决定**：同一 libc 实现下 `srand(seed)` 之后每次 `rand()` 的返回值序列是确定的，因此只要拿到种子和调用顺序，就能离线重建整个密钥流。
- **`ltrace` 动态拦截库调用**：`ltrace -e srand` 在 PLT 层拦截 `srand`，把实参打印出来（如 `srand(3021285795)`），完全绕过对“种子如何计算”的静态分析——即使种子来自自定义 MD5 等复杂逻辑，也能直接观测到最终值。
- **校验形式**：`xor_string_with_rand(s, s1)` 对每个输入字节执行 `s1[i] = s[i] ^ (rand() % 127)`，再 `memcmp(s1, target, len)`。因此 `input[i] = target[i] ^ (rand() % 127)`，逐字节即可还原。
- **为什么成立**：程序把“随机”当成密钥流，但 PRNG 是非密码学确定算法，种子被动态追踪得到后整个序列可复现；`% 127` 只影响取值范围，不影响可逆性。

## 触发条件

- 二进制调用 `srand(seed)`，seed 可来自任意计算逻辑；之后的 `rand()` 输出用于异或/加法等可逆运算生成校验值。
- 分析环境能运行样本（或至少能执行到 `srand` 调用）且装有 `ltrace`（Linux）；样本链接的是分析机可复现的 libc/CRT。
- 目标数组/密文已知（静态数据段或运行时 dump）。

## 利用步骤

1. `ltrace -e srand ./target` 运行样本，记录 `srand(<seed>)` 的参数。
2. 用 `ctypes.CDLL` 加载同版本 libc，声明 `srand(c_uint)` / `rand()->c_int`，先 `srand(seed)`。
3. 按程序消耗 `rand()` 的顺序，逐字节计算 `rand() % 127`，与目标数组异或得到输入字符。
4. 提交得到的字符串验证，或直接拼接出 flag。

## PoC

```bash
# 1) 动态截获种子
ltrace -e srand ./target
# target->srand(3021285795)
# 输出的种子也可能由程序自己打印/参与判断，按实际运行结果记录
```

```python
import ctypes, os

libc = ctypes.CDLL('libc.so.6')          # 与目标同版本
libc.srand.argtypes = [ctypes.c_uint]
libc.rand.restype = ctypes.c_int

target = [0x5C, 0x76, 0x4A, 0x78]        # 程序静态目标数组（示例前缀）
libc.srand(3021285795)                   # ltrace 截获的种子
out = []
for b in target:
    out.append(chr((libc.rand() % 127) ^ b))
print(''.join(out))
```

## 变体与关联

- 变体：种子在 Windows 程序里给 `msvcrt.dll` 的 `srand`，需用相同的 CRT（`msvcrt.srand/rand`）复现，序列与 glibc 不同。
- 变体：无法运行时用 gdb 在 `srand` 下断点读参数；或 `LD_PRELOAD` 写钩子打印种子；种子还可能来自时间/进程号，此时结合爆破窗口。
- 变体：`rand()` 参与加法/减法而非异或时，按同一密钥流做逆运算即可。
- 关联：[[ctf-reverse-self-inject-srand-rand-xor-shellcode-check]]（固定 srand 常量 + rand 异或 shellcode）、[[ctf-reverse-rc4-msvc-rand-tickcount-seed-bruteforce]]（种子候选爆破）、[[ctf-reverse-crackme-fixed-srand-aes-key-checksum-padding-keygen]]。
- 边界：程序在关键 `rand()` 之前还调用了其它 `rand()` 会改变序列位置，需按调用顺序精确复现；libc/CRT 版本不一致会导致序列不同；若改用了 `/dev/urandom` 等真随机源则失效。

## 检测与防御

- 检测（分析视角）：看到 `srand`/`rand` 与输入逐字节异或、取模比较的组合，优先动态截获种子而非静态逆推。
- 防御（实现视角）：不要把 `rand()` 当作密钥流或认证凭据；需要随机性时使用 `getrandom`/`/dev/urandom` 或密码学安全 PRNG（如 ChaCha20）；校验逻辑应使用带密钥的 MAC。
