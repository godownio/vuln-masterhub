---
id: ctf-reverse-self-inject-srand-rand-xor-shellcode-check
title: CrackMe 自注入校验 shellcode：UPX 脱壳 + patch 反调试后，OpenProcess 自身 PID + VirtualAllocEx/WriteProcessMemory 投递 srand(0x3419) rand() 异或的 139 字节 shellcode 并 call rax
type: scenario
domain: ctf
path: ctf/reverse
technique: upx-antidebug-self-inject-srand-rand-shellcode
tags:
- ctf
- reverse
- upx
- anti-debug
- self-injection
- srand
- shellcode
- x64
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1036
  verified_at: '2026-12-10T09:02:11+08:00'
  notes: 已对照原文核对：UPX 3.9+ 脱壳、IsDebuggerPresent/CheckRemoteDebuggerPresent 反调试 force jump（图01）、OpenProcess(0x1FFFFF,自身PID)+VirtualAllocEx(139,0x3000,4)+srand(0x3419) rand 异或 unk_140005080(0x8B)+WriteProcessMemory+VirtualProtectEx+v16(Buffer)、shellcode 长度 18 与 "flag" 循环异或逆出 flag{...} 均一致；dedup 候选为不同场景（固定 srand AES / 红队 loader），独立成卡成立；未验证：未实际运行样本
url: /docs/ctf/reverse/ctf-reverse-self-inject-srand-rand-xor-shellcode-check/
draft: false
kb_aliases:
- CrackMeEXE
- 自注入 shellcode 密码校验
- srand 0x3419 异或壳
- 139 字节 shellcode
- call rax 校验
- OpenProcess 自身 PID 注入
---

## 一句话结论

一个 UPX 加壳的 x64 CrackMe 把真正的密码校验藏进 139 字节 shellcode：主程序先用 `GetProcAddress` 动态取 `IsDebuggerPresent`/`CheckRemoteDebuggerPresent` 做反调试，再 `OpenProcess(0x1FFFFF, 自身 PID)` + `VirtualAllocEx` + `WriteProcessMemory` + `VirtualProtectEx` 把用 `srand(0x3419)` 派生 `rand()` 序列逐字节异或解密的 shellcode 注入**自己的进程**，最后把输入缓冲区作为参数 `call rax` 执行；分析时先 UPX 3.9+ 脱壳、patch 反调试跳转，在分配/调用点断点 dump（或用同一 MSVCRT `srand/rand` 复刻解密），再从 shellcode 内 `"flag"` 密钥的循环异或比较逆出密码。

## 原理

- **UPX 脱壳**：样本用 UPX（3.9 以上版本可 `upx -d` 直接脱）加壳，脱壳后才能看到 `main` 的真实逻辑。
- **反调试放在入口**：`main` 里 `GetModuleHandleA("kernel32.dll")` 后逐个 `GetProcAddress` 取 `OpenProcess/VirtualProtectEx/WriteProcessMemory/VirtualAllocEx/IsDebuggerPresent/CheckRemoteDebuggerPresent/GetCurrentProcessId`，任一为空即退出；随后调用 `IsDebuggerPresent`/`CheckRemoteDebuggerPresent` 并把结果参与后续流程——IDA 里表现为多处 `test/jz` 分支，patch 成强制跳转（或 NOP 掉检查）即可继续。
- **自注入的动机**：校验逻辑不放在主模块，而是运行时解密成 139 字节 shellcode，经 `OpenProcess(0x1FFFFF, FALSE, GetCurrentProcessId())` 打开自身、`VirtualAllocEx(...0x3000, PAGE_EXECUTE_READWRITE)` 分配、`WriteProcessMemory` 写入、`VirtualProtectEx` 改保护后由函数指针 `v16(Buffer)` 调用。静态扫描只看到 UPX 壳和一段密文，校验逻辑在运行时内存里才成形；这种"OpenProcess 自身 PID + Memory API + 函数指针调用"与真实木马的自注入 loader 同构。
- **可预测的解密**：`srand(0x3419u)` 之后对 `unk_140005080`（139 字节）循环 `*v19 ^= rand()`（`v18 < 0x8B`）。MSVCRT 的 `srand/rand` 是确定性的，同一 CRT/种子序列可离线复刻；也可以在 `VirtualAllocEx` 返回后于调试器里直接 dump 已解密的明文。
- **shellcode 的校验**：进入 shellcode 后先求输入长度必须为 18，然后逐字节比较 `expected[i] == key[i % 4] ^ input[i]`，其中 `key` 为 `v5 = 1734437990 = 0x67616C66`（小端即 `"flag"`），`expected` 由 `v4[0..3]` 的常量数组拼成。把 expected 与 `"flag"` 循环异或即得 18 字节密码（本例 `flag{...}`）。

## 触发条件

- 目标是 x64 Windows CrackMe，UPX 加壳（旧版可用 `upx -d`；魔改壳需先修 magic/手动 dump）。
- 样本调用 `IsDebuggerPresent`/`CheckRemoteDebuggerPresent` 等反调试；直接调试会被干扰，需先 patch 分支。
- 校验在运行时解密的自注入 shellcode 中完成；密文以固定种子 `srand/rand` 派生流异或。
- 分析机有 IDA（反编译 + patch）与 Python（复刻 `rand()` 或处理 dump）。

## 利用步骤

1. `upx -d` 脱壳（或按 UPX 版本/魔改情况手动处理），得到可正常反编译的 PE。
2. IDA 打开脱壳样本，定位 `main` 中动态解析 API 与反调试分支：`IsDebuggerPresent`/`CheckRemoteDebuggerPresent` 结果参与跳转处改为止跳转或 NOP（图中是把 `jz short loc_1400112A` 强制跳转）。
3. 静态识别注入链：`GetCurrentProcessId` → `OpenProcess(0x1FFFFF)` → `VirtualAllocEx(139, 0x3000, 4)` → `srand(0x3419)` + `rand()` 异或 `unk_140005080` → `WriteProcessMemory` → `VirtualProtectEx` → `v16(Buffer)`。
4. 取明文 shellcode：在 `VirtualAllocEx` 返回后/`WriteProcessMemory` 前后下断，dump 139 字节；或按 MSVCRT `srand(0x3419)` 的 `rand()` 序列离线对 `unk_140005080` 异或复刻。
5. 反编译 shellcode：确认长度 18、常量数组与比较式 `expected[i] == key[i%4] ^ input[i]`（key=`"flag"`）。
6. 对 expected 与 `"flag"` 循环异或解出密码，重跑程序验证 `CORRECT!`。

## PoC

```python
# 从 shellcode 反编译结果提取的 expected 常量与 "flag" 循环异或（文章实测）
s = [0x11, 0x0F, 0x15, 0x01, 0x1D, 0x2D, 0x0F, 0x09,
     0x56, 0x15, 0x52, 0x03, 0x39, 0x35, 0x52, 0x13, 0x59, 0x11]
key = b"flag"
print(''.join(chr(b ^ key[i % 4]) for i, b in enumerate(s)))
# flag{...}
```

```text
主程序注入链（反编译要点）：
OpenProcess(0x1FFFFF, FALSE, GetCurrentProcessId())
VirtualAllocEx(hSelf, 0, 139, MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE)
srand(0x3419); do { unk_140005080[i] ^= rand(); } while (++i < 0x8B)
WriteProcessMemory(hSelf, remote, unk_140005080, 139, &written)
VirtualProtectEx(hSelf, remote, 139, ...) → call remote(Buffer)
```

## 变体与关联

- 关联：[[pentest-c2-zig-shellcode-loader-self-inject-xor-multi-mode]] 是"自注入 loader"的构造视角（OpenProcess 自身 + VirtualAllocEx + WriteProcessMemory + CreateThread），本卡是同一原语在 CTF 题中**藏校验逻辑**的逆向视角；区别在触发与目的（密码校验而非上线），分析时关注点也不同（dump/复刻解密 vs 编写加载器）。
- 关联：[[ctf-reverse-crackme-fixed-srand-aes-key-checksum-padding-keygen]]（固定种子 `srand` 派生 AES 密钥）与 [[ctf-reverse-sm4-srand-seed-key-schedule]]（glibc `srand/rand` 生成密钥）：同属"固定种子 PRNG 可预测"的问题，只是本卡用于生成 XOR 流解密 shellcode。
- 关联：[[ctf-reverse-upx-custom-vm-unreachable-decrypt-rol-xor-ror-inverse]]、[[ctf-reverse-upx-magic-rc4-addition-decrypt]] 等 UPX 变体处理。
- 变体：反调试可换成 `NtQueryInformationProcess`/`OutputDebugString`/时间差；shellcode 可取 CRC32/哈希校验；`srand` 种子可硬编码或由常量/时间派生（后者需动态 dump）。
- 边界：魔改 UPX 不能直接 `upx -d`；若 CRT 不同（`rand` 实现差异）离线复刻会对不上，此时直接断点 dump 更稳。

## 检测与防御

- 逆向判据：脱壳后主函数出现"动态解析反调试 API + `OpenProcess(GetCurrentProcessId())` + `VirtualAllocEx` + `WriteProcessMemory` + 函数指针调用"的组合；密文区在 `srand(固定常量)` 后被 `rand()` 流异或。
- 防御/出题视角：自注入 + 运行时解密确实抬高静态分析成本，但可预测 PRNG、固定常量数组与可 dump 的内存使动态分析仍能还原；需要更强保护时应使用非确定性密钥与完整性校验。
- 检测视角（真实样本）：进程对自身 PID 调用 `OpenProcess` + `VirtualAllocEx` RWX + `WriteProcessMemory` + 调用非模块内存，配合 `srand(固定常量)` 的常量异或循环，是 loader/自注入的典型行为特征，可用 EDR 规则与内存扫描捕获。
