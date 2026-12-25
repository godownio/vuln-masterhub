---
id: code-analysis-reverse-windows-windbg-pe-entry-rva-breakpoint-runtime-decrypt-dump
title: WinDbg 双机内核调试：用 PE 入口点 RVA 把 IDA 地址换算成运行时地址下断（base+poi(poi(base+0x3c)+base+0x28)-(entry-addr)），断在解密函数前后 dump 明文
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: windbg-kernel-pe-entry-rva-breakpoint-runtime-decrypt-dump
tags:
- reverse
- windows
- windbg
- kernel
- debugging
- driver
- pe
- breakpoint
- memory-dump
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1536
  verified_at: '2026-12-22T14:48:44+08:00'
  notes: 已对照原文核对；地址换算公式与 WinDbg 命令与原文一致；图片未下载，仅依据正文核对
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-windbg-pe-entry-rva-breakpoint-runtime-decrypt-dump/
draft: false
kb_aliases:
- WinDbg 断点地址换算
- poi(poi(base+0x3c)+base+0x28)
- PE 入口点 RVA 运行时地址
- sxe ld 模块加载断点
- 驱动解密函数 内存 dump
- IDA 地址 转 WinDbg 地址
- 双机内核调试 断点
- F10 单步 解密函数
---

## 一句话结论

双机内核调试时目标驱动的加载基址与 IDA 默认基址不同：用 `lm` 取模块基址 base 后，按 PE 头算出运行时入口点 `base + poi(poi(base+0x3c) + base + 0x28)`，再减去"IDA 入口点 − 目标 VA"的差值，就能把任意 IDA 地址换算成运行时地址并 `bp`；配合 `sxe ld:<模块>` 模块加载断点与用户态触发（打开设备、停止驱动），在卸载例程调用解密函数前断下，`F10` 步过解密调用后重新 dump 同一块内存即可看到运行时解密的明文。

## 原理

- **地址差异**：驱动是 PE 映像，`lm` 给出运行时加载基址 base（原文 `0x94f8c000`）；IDA 默认按 ImageBase（驱动常见 `0x10000`）显示 VA，两者相差一个随机基址，所以 IDA 里的 `0x110e7` 不能直接下断。
- **从 PE 头取入口点 RVA**：`base+0x3c` 是 DOS 头的 `e_lfanew`（NT 头偏移）；`base + e_lfanew + 0x28` 是可选头 `AddressOfEntryPoint`（PE32 与 PE32+ 该字段都位于 NT 头偏移 `0x28`）。所以 `poi(poi(base+0x3c)+base+0x28)` 是入口点 RVA，`base + poi(poi(base+0x3c)+base+0x28)` 是运行时入口点 VA。
- **换算公式**：模块内各位置相对入口点的偏移不变，`运行时目标 = 运行时入口 − (IDA 入口 − IDA 目标)`。原文 IDA 入口 `0x1503E`，目标为解密调用前的 `push eax`（VA `0x110e7`），所以 `bp 94f8c000+poi(poi(94f8c000+0x3c)+94f8c000+0x28)-(1503e-110e7)`。
- **模块加载断点**：`sxe -c "ds poi(@esp+4); kv" ld:<模块名>` 在指定模块加载时中断，并执行 `-c` 后的命令（`ds poi(@esp+4)` 看模块名，`kv` 看调用栈），用来在驱动加载瞬间抓住调试时机；之后 `g` 让虚拟机继续，再在虚拟机里加载/启动驱动。
- **核对再下断**：`u <算出的地址>` 反汇编与 IDA 对照一致后再 `bp`，避免算错。
- **解密时机与内存位置**：卸载例程（`0x110A4`）末尾调用解密函数（`0x11482`），参数为密钥 P 与密文指针（IDA `0x14000`，即 RVA `0x4000`，运行时 VA = `base + 0x4000`；按原文 base `0x94f8c000` 推得 `0x94f90000`，原文文字写作 94f9000）。调用前 dump 到的是密文；`F10` 单步越过该调用后同一地址已被原地改写成明文（原文提示明文以 "Cong." 开头、长 37 字节，用来确认）。
- **触发时序**：先在虚拟机运行用户态程序 `CreateFile` 打开设备（初始化密钥），再停止驱动 → 执行卸载例程 → 断点命中。

## 触发条件

- 双机内核调试环境（原文：主机 Win7 x64 + 32 位 WinDbg，虚拟机 Win7 x86；串口/命名管道或网络内核调试均可，搭建见关联卡）。
- 有 IDA 静态分析结果（入口点与目标函数 VA），驱动没有会干扰调试的反调试。
- 目标逻辑在可触发路径上（如卸载例程、设备打开），能从用户态/系统侧触发。
- 能读目标内存，无会拦截的防护。

## 利用步骤

1. 配好双机内核调试并连上 WinDbg；中断后下模块加载断点：`sxe -c "ds poi(@esp+4); kv" ld:<驱动模块名>`。
2. `g`；在虚拟机中安装并启动驱动，命中加载断点后 `lm` 记下模块基址 base。
3. 算运行时入口：`? base + poi(poi(base+0x3c)+base+0x28)`，对照 IDA 入口（原文 `0x1503E`）确认换算正确。
4. 算目标断点：`bp base + poi(poi(base+0x3c)+base+0x28) - (0x1503E - <IDA 目标 VA>)`（原文在 `0x110e7` 的 `push eax` 处）。
5. `u <地址>` 核对反汇编与 IDA 相同后 `bp`。
6. `g` 继续；在虚拟机里运行用户态程序 `CreateFile` 打开设备（初始化密钥），然后停止驱动 → 触发卸载例程 → 断点命中。
7. 观察传入的两个指针（密钥 P 与密文地址），对密文地址（原文运行时 `0x94f90000`）`db`/`dd` 看到密文。
8. `F10` 单步越过解密调用后重新 dump 同一地址，得到明文（以 "Cong." 开头、37 字节）。

## PoC

原文为 WinDbg 交互命令，无脚本；核心命令序列如下（base 每次不同，需替换为 `lm` 结果）：

```text
0: kd> sxe -c "ds poi(@esp+4); kv" ld:<driver-module>
0: kd> g
# 虚拟机中安装并启动驱动，命中 ld 断点后：
0: kd> lm
# 记录 base，例如 94f8c000
0: kd> ? 94f8c000 + poi(poi(94f8c000+0x3c) + 94f8c000 + 0x28)
# 得到运行时入口点 VA
0: kd> bp 94f8c000+poi(poi(94f8c000+0x3c)+94f8c000+0x28)-(1503e-110e7)
0: kd> u <上一步算出的地址>       # 核对与 IDA 0x110e7 处指令一致
0: kd> g
# 虚拟机中运行 CreateFile 打开设备 -> 停止驱动 -> 断点命中
0: kd> db 94f90000 L 0x40          # 解密前：密文
0: kd> p                           # F10 步过解密函数
0: kd> db 94f90000 L 0x40          # 解密后：明文
```

```text
换算规则（等价形式）：
runtime_va = base + entry_rva - (ida_entry_va - ida_target_va)
entry_rva  = poi(poi(base + 0x3c) + base + 0x28)
# 0x3c: DOS e_lfanew；0x28: OptionalHeader.AddressOfEntryPoint（PE32/PE32+ 相同）
# 原文 IDA 基址 0x10000，IDA 0x14000 即 RVA 0x4000 -> 运行时 0x94f8c000+0x4000=0x94f90000
```

## 变体与关联

- 变体：也可把 IDA 的加载基址改成运行时 base（或把 WinDbg 的 base 折算成 IDA 偏移），本质都是"RVA 不变"。
- 变体：有 PDB 符号时可直接 `bp 模块!函数`，不必手算；无符号时用本卡公式。
- 变体：若解密结果写到新缓冲而不是原地改写，应 dump 输出参数指向的内存。
- 变体：`sxe ld:` 的 `-c` 命令可按需换成 `lm; g` 等；也可以在 DriverEntry 入口下断。
- 关联：[[code-analysis-reverse-windows-kernel-debugging-vmware-windbg]]（双机内核调试环境搭建）、[[code-analysis-dynamic-debugging-windbg-dmp-pdb-ida-address]]（dump+PDB 的地址对齐）、[[code-analysis-reverse-anti-debug-kddebuggerenabled-kernel-debugger-check]]（内核调试器检测）、[[code-analysis-reverse-windows-driver-create-pid-check-nop-key-init]]（触发前绕过设备打开例程 PID 校验）。
- 边界：驱动若有反调试（KdDebuggerEnabled 等）需先处理；x64 下公式同样适用（入口字段偏移不变），但寄存器/调用约定不同；`F10` 后是否原地改写取决于解密函数实现。

## 检测与防御

- 防御：驱动检测内核调试器（`KdDebuggerEnabled`、`KdDebuggerNotPresent` 等）；明文/密钥不要长期留在内存（解密后尽快清零）；生产环境禁用内核调试与调试串口、开启 Secure Boot/HVCI。
- 检测：BCD 中出现调试启动项、`bcdedit /dbgsettings` 开启、虚拟机串口命名管道等（见关联卡）。
- 分析侧：优先加载符号；对无符号驱动用本卡的 RVA 换算，并用 `u` 核对后再下断。
