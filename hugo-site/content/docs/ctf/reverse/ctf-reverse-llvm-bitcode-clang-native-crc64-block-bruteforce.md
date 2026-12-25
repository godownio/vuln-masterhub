---
id: ctf-reverse-llvm-bitcode-clang-native-crc64-block-bruteforce
title: LLVM bitcode 逆向赛题：clang 把 .bc 编成本地可执行再上 IDA，识别 CRC-64/WE 后按 2 字节块独立爆破拼出 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: llvm-bitcode-clang-native-crc64-per-block-bruteforce
tags:
- ctf
- reverse
- llvm
- bitcode
- llvm-ir
- crc64
- brute-force
- ida
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1026
  verified_at: '2026-12-10T05:08:26+08:00'
  notes: 已对照原文与 img/02 核对：clang 编译 .bc、IDA 分析、v5=-1、每字节 v5^=byte<<56、8轮最高位判定的 poly=0x42F0E1EBA9EA3693、return ~v5 与原文一致；密文 96 字节按 8 字节小端分 12 块、每块 2 字节枚举 65536 空间爆破与原文 PoC 一致。已由 verifier 修正算法命名：该实现为 MSB-first 无反射+初值全1+末尾取反，即 CRC-64/WE（ECMA-182 多项式），原卡误称 CRC-64/XZ（XZ 为反射变体），正文与 alias/title/PoC 注释均已改，并在原理中注明区别。未验证点：未在本机编译 .bc 复跑。
url: /docs/ctf/reverse/ctf-reverse-llvm-bitcode-clang-native-crc64-block-bruteforce/
draft: false
kb_aliases:
- dragon.bc
- LLVM bitcode 逆向
- clang 编译 .bc
- crc64 每两字节爆破
- CRC-64/WE poly 0x42F0E1EBA9EA3693
---

## 一句话结论

拿到 LLVM bitcode（`.bc`）赛题时，不必先啃 LLVM IR：用 `clang dragon.bc -o dragon.exe`（或 `llvm-dis` 出 `.ll` 辅助阅读）把 bitcode 编成本地可执行，IDA 即可按常规 PE/ELF 分析；识别出校验函数是 CRC-64/WE（poly `0x42F0E1EBA9EA3693`、初值全 1、无反射、末尾按位取反）后，因为题目把 flag 按每 2 字节一块分别计算 CRC64，直接对每块在 2^16 空间内独立爆破即可逐块还原明文拼回 flag。

## 原理

- **`.bc` 是什么**：LLVM bitcode 是 LLVM IR 的二进制容器格式，保存的是中间表示而非机器码。`clang` 能直接把它当作输入编译（`clang a.bc -o a.exe`），逻辑被完整保留到本地可执行文件；这样就不需要 LLVM 专用插件，IDA/Ghidra 的反编译体验与普通程序一致。`llvm-dis a.bc -o a.ll` 则可先看可读 IR（常能直接读到常量、比较逻辑）。
- **CRC-64 的参数识别**：反编译中 `v5 = -1`（初值 0xFFFFFFFFFFFFFFFF）、每字节 `v5 ^= byte << 56`（MSB 优先、无反射）、每轮 8 次“最高位为 1 则左移后异或 poly”，poly 常量 `0x42F0E1EBA9EA3693`（ECMA-182 多项式），最后 `return ~v5`（末尾异或全 1）。这些参数与 CRC-64/WE（ECMA-182 多项式、非反射）变体一致，可用标准实现复算验证；反射实现的 CRC-64/XZ 虽用同一多项式，但 refin/refout=true，不能直接套用。
- **为什么能分块爆破**：赛题把明文每 2 字节当作一个独立输入调用该 CRC64 函数，密文数组按 8 字节小端整数存放。2 字节输入空间只有 65536 种，直接枚举 `(a,b)` 使 `crc64(bytes([a,b])) == target` 即可；12 个块（96 字节密文）逐块爆破后顺序拼接就是 flag。块间无链式依赖（无前一状态参与），所以暴力可行；若块更长或带链式初值，则需改用 z3/中间相遇或利用 CRC 的线性性质。
- **边界**：若 `.bc` 依赖特定 target triple/运行时（异常、C++ 运行时），需要匹配的 clang 版本与链接环境；爆破只在“块短且彼此独立”时成立。

## 触发条件

- 题目附件为 `.bc`/`.ll`（LLVM bitcode/IR），直接反编译工具不认或体验差。
- 校验是对短块做的 CRC 类无密钥哈希比较，密文可读出且分块长度很小。
- 本地可安装 clang（版本与 bitcode 的 LLVM 版本兼容）。

## 利用步骤

1. `clang xxx.bc -o xxx.exe` 生成可执行；顺手 `llvm-dis xxx.bc -o xxx.ll` 查看 IR 常量与函数结构。
2. IDA 打开可执行，定位校验/比较逻辑，识别哈希算法与参数（初值、poly、输入/输出反射、末尾异或）。
3. 提取密文数组，按块宽切成整数（注意大小端，本例为 8 字节小端 uint64）。
4. 写脚本对每块枚举可能明文空间，命中即记录；多块拼接得到 flag 后代入原程序验证。
5. 块较长时改用算法结构逆推（CRC 线性）或 z3 约束求解。

## PoC

```python
import itertools

def crc64(data: bytes) -> int:                    # 与题目实现一致的 CRC-64/WE 参数
    poly, crc = 0x42F0E1EBA9EA3693, 0xFFFFFFFFFFFFFFFF
    for b in data:
        crc ^= b << 56
        for _ in range(8):
            crc = ((crc << 1) ^ poly) & 0xFFFFFFFFFFFFFFFF if crc & (1 << 63) else (crc << 1) & 0xFFFFFFFFFFFFFFFF
    return ~crc & 0xFFFFFFFFFFFFFFFF

raw = bytes([0x47, 0x7B, 0x9F, 0x41, 0x4E, 0xE3, 0x63, 0xDC])  # 密文首块（示例）
target = int.from_bytes(raw, 'little')
for a, b in itertools.product(range(256), repeat=2):
    if crc64(bytes([a, b])) == target:
        print(f"block 0: {chr(a)}{chr(b)}"); break
```

说明：块长按题目实际调整（本例每块 2 字节）；密文、poly 与初值取自题目实现，完整密文数组共 12 块。该链路按文章代码还原，未在本机复跑。

## 变体与关联

- 直接读 IR：`llvm-dis` 后常量与分支常直接可读，可省去反编译。
- CRC 类校验的通用逆推：[[ctf-reverse-crc32-table-missing-entry-reverse-permutation]]、[[ctf-reverse-tag-crc32-encrypted-sqlite-seed-rc6]]。
- 已知前缀/小空间爆破思路见 [[ctf-reverse-base58-xor-key-bruteforce]]；块间有依赖时改用 [[ctf-reverse-z3-constraint-equation-solve]] 一类约束求解。
- 边界：bitcode 版本不兼容、运行库缺失、块长较大时爆破不可行，需要按算法结构逆推。

## 检测与防御

- 本题型为 CTF 场景，无直接攻击面；对防御方而言，bitcode 只提供“看不懂”的浅层保护，编译成本地代码后即可被常规工具分析，不能作为安全边界。
- 若真实产品用 LLVM IR 承载敏感校验，应视为可逆逻辑，改为服务端校验或密码学强度方案。
