---
id: ctf-reverse-emulator-fixed-address-hidden-check-decoy-flag
title: 自定义模拟器题：二进制内校验是诱饵，模拟器对固定 mmap 地址的 hook 才是真实校验
type: scenario
domain: ctf
path: ctf/reverse
technique: custom-emulator-fixed-address-hook-decoy-check
tags:
- reverse
- emulator
- custom-vm
- decoy
- mmap
- cross-arch
- mips
- challenge-analysis
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1129
  verified_at: '2026-12-13T07:33:22+08:00'
  notes: 已通读原文并读取全部2图；图01确认mmap固定地址0x23000，图02确认格式校验与dword_C32318后调用sub_22E140/sub_22E0F0；emu hook sub_33D8E0对0x23000判定与魔改RC4比较，mips_bin内假flag dynamic_reverse与本机right模拟器wrong现象与卡一致
url: /docs/ctf/reverse/ctf-reverse-emulator-fixed-address-hidden-check-decoy-flag/
draft: false
kb_aliases:
- 模拟器隐藏校验
- emu 额外校验
- 固定地址 mmap 钩子
- 假 flag 诱饵
- 异构架构模拟器题
- mmap 0x23000
---

## 一句话结论

当题目给一个异构架构二进制（如 MIPS）和一个自定义模拟器时，要警惕“二进制内的校验只是诱饵”：程序自己可能只检查一个假 flag（本机直接运行能通过），而评分用的模拟器会在访客程序触碰某个固定 `mmap` 地址时插入额外校验；此时必须逆模拟器——用固定地址常量（本例 0x23000）在模拟器二进制里定位 hook 函数，去花指令后还原真实校验逻辑，再按该逻辑求解输入。

## 原理

- 异构架构题常用“跨架构二进制 + 自定义模拟器”的形式分发：参赛者本机没有对应架构运行环境，只能靠题目给的 emu 运行；模拟器知道访客程序的内存布局，可以在特定地址/系统调用/指令上做插桩。
- 目标程序 `ftext` 做了两件事：把一段字节用 `i & 3 ^ byte` 解密后拷到 `mmap(0x23000, 0x1000, RWX, MAP_FIXED...)` 映射的可执行页并当作函数调用；同时把一段密文写到该映射的固定偏移。二进制内的检查用一段可静态解出的密钥比较，解出来是 `flag{dynamic_reverse}` 这类假 flag——本机原生运行输入它返回 right。
- 模拟器在访客访问 0x23000 附近内存时触发自己的函数（`sub_33D8E0`）：它先判断访客给出的地址/状态，再用自己的算法（魔改 RC4）处理访客输入，异或一个全局常量、交换若干字节后与内置密文数组比较，命中才把“成功”标志写回，最终决定输出 right/wrong。
- 因此同一输入在两种运行方式下行为可能不同：本机通过 ≠ 评测通过。差异点（本机 right、模拟器 wrong）就是“还有一层校验在环境里”的信号。
- 模拟器通常有混淆（花指令、跳转撕裂），但插桩逻辑离不开访客布局常量；拿 `mmap` 地址、结构体偏移等魔数在 emu 中交叉引用，能快速落到 hook 函数。
- 本质：校验逻辑被拆到“被测程序”和“执行环境”两处，静态只逆二进制会漏掉真实判定；逆题要先确认“到底谁在评分”。

## 触发条件

- 题目提供自定义模拟器/加载器来运行异构架构二进制，评测环境与本地运行方式不同（或题目提示“用给定 emu 运行”）。
- 二进制内出现固定地址 `mmap`/`VirtualAlloc`（MAP_FIXED）并把数据/代码放进去执行，或存在其它可被环境观测的“魔法地址”。
- 本机原生运行与模拟器运行的判定结果不一致，或假 flag 明显是提示词（如 dynamic_reverse）。
- 模拟器二进制可获取（题目附带），便于静态分析与调试。

## 利用步骤

1. 分别用原生环境与题目模拟器运行同一输入，确认结果差异；把二进制内静态可解的 check 解开，识别诱饵 flag。
2. 在二进制里记录所有固定地址常量（mmap 基址、结构偏移、魔数），本例为 0x23000。
3. 在模拟器二进制中搜索该常量（IDA 立即数/交叉引用），定位到访客内存访问分发函数；对周围花指令做 patch/去混淆（NOP、修复跳转、重建函数）。
4. 还原 hook 的调用条件（访客访问了哪个地址/什么状态）与真实校验算法：输入如何取（寄存器/内存/参数）、如何变换、与哪段密文比较、成功标志写到哪里。
5. 按校验算法求解输入：若算法对每个字符独立（或小空间可枚举），逐字符爆破；若依赖密钥/全局常量，先恢复常量（可结合动态调试观察）。
6. 把求出的输入交给模拟器运行验证 right，即真实 flag。
7. 若模拟器还有多层 hook，重复 3–6；必要时在模拟器上挂调试器观察 hook 触发时的内存与寄存器。

## PoC

```text
# 现象对比（示意）
$ ./mips_bin            # 原生 qemu/直跑：输入假 flag -> right
$ ./emu ./mips_bin      # 题目模拟器：同一输入 -> wrong

# 定位 hook（IDA）
# 1) 在 mips_bin 中确认 mmap(0x23000, 0x1000, 7, ...)，把 opcode 解密后拷入并 call
# 2) 在 emu 中搜索立即数 0x23000 -> sub_33D8E0
# 3) 去花指令后可见：访客访问该页时取出输入，调用魔改 RC4（sub_33D48E），
#    异或全局常量、swap(7,11)/swap(12,16)，与 enc 数组比较，命中置成功标志
```

## 变体与关联

- hook 目标不一定是 mmap 地址：也可能是特定 syscall 号、特定指令 opcode、特定文件路径、时间/随机数返回值；思路相同——找“环境与程序共享的常量/接口”。
- 模拟器可能只在校验模式下启用 hook（题目分发两个模式），可对比模拟器不同模式的分支差异定位。
- 求解阶段若是魔改 RC4/分组加密，见 [[ctf-reverse-modified-rc4-bitmix-per-char-bruteforce]]；若是纯比较，直接 dump 期望值。
- 关联：[[code-analysis-dynamic-debugging-heterogeneous-arch-qemu-gdb-multiarch]]（异构架构动态调试基础）、[[code-analysis-reverse-machine-code-so-reuse-cross-bitness]]（跨架构/跨位数分析）。
- 边界：若模拟器就是标准 qemu 且未插桩，则真实校验仍在二进制内；若无法获取模拟器二进制，只能靠行为差分黑盒推断。

## 检测与防御

- 出题视角：把真实校验放在执行环境而不是被测二进制，可有效对抗纯静态逆向；但要注意模拟器本身的常量/分支会暴露 hook，需配合去花指令与常量混淆。
- 分析视角：不要假设“能本机跑通就是过了”；先确认评分链路，再决定逆谁。
- 防护/加固（真实场景）：不要信任题目/第三方提供的模拟器运行敏感校验；对执行环境做完整性校验。
