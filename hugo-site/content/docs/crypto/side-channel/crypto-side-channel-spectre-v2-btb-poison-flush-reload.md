---
id: crypto-side-channel-spectre-v2-btb-poison-flush-reload
title: Spectre V2 跨进程泄露：毒化分支目标预测器让 victim 预测执行 gadget，FLUSH+RELOAD 经共享页还原 secret
type: scenario
domain: crypto
path: crypto/side-channel
technique: spectre-v2-btb-poisoning-flush-reload
tags:
- crypto
- side-channel
- spectre
- cve-2017-5715
- speculative-execution
- branch-prediction
- flush-reload
- cache-timing
cve:
- CVE-2017-5715
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1267
  verified_at: '2026-12-14T19:38:05+08:00'
  notes: 已对照原文与15张图片核对：BTB毒化、BHB/IBTB结构、FLUSH+RELOAD共享页探测与trainer/evictor布置均与原文一致；原文仅在i3-2310m/i7-4790/i7-6700HQ测试、未给受影响CPU区间，versions已clear；CVE-2017-5715与原文一致
url: /docs/crypto/side-channel/crypto-side-channel-spectre-v2-btb-poison-flush-reload/
draft: false
kb_aliases:
- Spectre V2
- CVE-2017-5715
- 分支目标注入
- Branch Target Injection
- BTB 毒化
- FLUSH+RELOAD 跨进程泄露
- 预测执行侧信道
---

## 一句话结论

Spectre V2（CVE-2017-5715）利用分支目标预测器在间接跳转处按历史预测目标地址：攻击者在与 victim 相同虚拟地址处训练 BTB，使其预测跳转到 victim 中一个以攻击者可控寄存器为指针的 gadget，victim 预测执行时把 secret 字符映射为共享页 ProbeTable 中某个缓存行的访问；攻击者随后用 FLUSH+RELOAD + `rdtsc` 逐行测量命中时间，还原出跨进程的敏感信息。

## 原理

- **预测执行不回滚缓存**：间接跳转（`call rax`、`jmp [rax]`、`ret`）的目标地址需要访存，GOT 缓存行被刷新时会有数百周期延迟；CPU 按分支预测继续执行后续指令。预测失败只回滚寄存器/架构状态，已改变的缓存状态保留，这是缓存侧信道的基础。
- **预测器在虚拟地址层面工作**：Haswell 的分支目标预测器包含通用预测器（BTB 记录“分支源地址→目标地址”，用地址低位索引，存在混叠）、间接分支预测器（58 位 BHB 分支历史 + 哈希索引 IBTB + 2 位饱和计数器）和返回预测器，由双峰选择器汇总。每个核心独占预测器，但同核（含超线程）上运行的进程会互相影响；预测器输入输出都是虚拟地址，与物理地址无关。
- **毒化**：训练进程在自身地址空间与 victim 相同的虚拟地址 `src` 处布置 `jmp`，形成 `src→dst2→src` 无限循环，既把 BTB 中 `src` 的目标改写为 `dst2`（victim 中 gadget 的地址），又用规则数据填满 BHB、破坏 victim 在 `src` 前的分支历史，使间接分支预测器失效、回落到通用 BTB。`-fno-pie` 编译保证 victim 每次加载的虚拟地址不变，训练进程可精确模拟。
- **gadget 与可控寄存器**：victim 在 `sprintf@plt` 前会把攻击者发送的整数装入 `rdx`；gadget 用 `movb (%rdx), %ah; movl ProbeTable(%eax), %eax` 把 `rdx` 指向的 secret 字符左移 8 位后作为 ProbeTable 的下标访存，将该缓存行带入缓存。
- **隐蔽通道**：victim 的 `.rodata` 中放置 64KB `ProbeTable`（256 字符 × 步长 256），攻击者用 `mmap(MAP_SHARED)` 映射同一物理页；`FLUSH+RELOAD` 以 0x100 步长逐缓存行 `clflush` 后测访问时间，命中行（时间短）对应字符。原文在 Haswell i7-4790 上验证，SandyBridge/Skylake 平台效果较差。

## 触发条件

- CPU 具备预测执行且未启用有效缓解（微码 IBRS/IBPB、retpoline、内核补丁等）；攻击者与 victim 运行在同一物理 CPU（需每核布置 trainer）。
- victim 存在目标地址受攻击者影响、且预测执行时寄存器可控的间接跳转（本例 `sprintf@plt` 的 GOT 间接跳转 + 可控 `rdx`），以及可被预测执行的泄漏 gadget。
- 攻击者能将 victim 的探测表（可执行文件或共享库页面）映射进自身地址空间（同机、同用户或共享只读页）。
- 用户态可执行 `clflush` 与 `rdtsc`（x86 默认允许）。

## 利用步骤

1. 在 victim 中确定共享/可映射的探测表（示例在 `.rodata` 放 64KB ProbeTable），攻击者 `mmap(NULL, 0x10000, PROT_READ, MAP_SHARED, fd, 0x20000)` 映射同一物理页。
2. 分析 victim 找到可控寄存器的间接分支与 gadget（示例：`sprintf@plt` 处 `jmpq *GOT`，`rdx` 可控；gadget 执行 `movb (%rdx),%ah; movl ProbeTable(%eax),%eax`）。
3. 每个核心 fork 一个 trainer 和一个 evictor：trainer 用 ptrace 注入循环 `mov sprintf@plt, rax; call rax; jmp loop`，把 `sprintf@got` 改写为 gadget 地址、把 gadget 首字节改为 `ret`，并循环训练 BTB；evictor 持续刷新 `sprintf@got` 缓存行制造访存延迟窗口。
4. attack 进程通过 socket 向 victim 循环发送 secret 地址（如 0x630480），触发 victim 在 `sprintf@plt` 处预测执行 gadget。
5. attack 对 ProbeTable 以 0x100 为步长逐行执行 FLUSH+RELOAD，记录命中次数；某位置命中超过 4 次即判定为该字符。
6. 逐字符重复，拼接出 victim 进程中的 secret。

## PoC

victim 侧探测表与 gadget（示例）：

```c
__attribute__((section(".rodata.transmit"), aligned(0x10000)))
const char ProbeTable[0x10000] = {'x'};   // 64KB，256 字符 × 0x100 步长

__asm__(".text\n.globl gadget\ngadget:\n"
        "xorl %eax, %eax\n"
        "movb (%rdx), %ah\n"          // rdx 由攻击者输入控制，指向 secret
        "movl ProbeTable(%eax), %eax\n"
        "retq\n");
```

FLUSH+RELOAD 计时（用户态 `clflush` + `rdtsc`）：

```c
asm __volatile__(
    " mfence\n lfence\n rdtsc\n lfence\n"
    " movl %%eax, %%esi\n"
    " movl (%1), %%eax\n"
    " lfence\n rdtsc\n"
    " subl %%esi, %%eax\n"
    " clflush 0(%1)\n"
    : "=a" (time) : "c" (adrs) : "%esi", "%edx");
return (time < THRESHOLD);
```

trainer 注入的循环：

```asm
loop:
    mov  sprintf@plt, rax
    call rax
    jmp  loop
```

## 变体与关联

- 变体：实际利用把 ProbeTable 与 gadget 放入共享 `.so`，跨进程/跨用户映射；同一原理可跨 VM、跨沙箱（云多租户）泄漏宿主内存。
- 变体：探测通道可换成其他共享内存（如页面去重/共享库），计时可用 `clflush`+`rdtsc`、Prime+Probe 等。
- 关联：Meltdown 利用乱序执行绕过权限检查直接读内核内存，Spectre 不依赖越权，靠误导合法代码路径预测执行，两者利用原语与缓解不同。
- 边界：启用 retpoline/IBRS/IBPB 微码缓解、关闭高精度计时器、进程不共享页或预测器跨核隔离时，该链不成立或成功率大幅下降。

## 检测与防御

- 检测：高频 `clflush`/`rdtsc` 序列、同一核心上大量短命 trainer/evictor 进程、对自身可执行文件/共享库的 `MAP_SHARED` 映射与异常探测访问。
- 防御：更新 CPU 微码并启用 IBRS/IBPB；内核启用 retpoline 编译与 Spectre v2 缓解；对敏感进程使用核心隔离/关闭超线程；降低计时器精度（如浏览器）。
- 加固：云环境按租户隔离物理核或启用厂商侧信道缓解；对高敏感密钥操作使用恒定时间实现并避免依赖秘密的分支/访存。
