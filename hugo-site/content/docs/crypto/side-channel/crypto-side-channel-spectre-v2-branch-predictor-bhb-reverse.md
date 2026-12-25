---
id: crypto-side-channel-spectre-v2-branch-predictor-bhb-reverse
title: Spectre v2 前置逆向：超线程双实例 CLFLUSH 间接调用测时法摸清 x86 分支预测器——通用 BTB 低 31 位源地址 8 对 XOR 混叠、BHB 存 ≥26 个 taken 分支且每次左移 2 位、源/目标仅低 20 位有效
type: scenario
domain: crypto
path: crypto/side-channel
technique: spectre-v2-branch-predictor-bhb-reverse
tags:
- crypto
- side-channel
- spectre
- cve-2017-5715
- btb
- branch-history-buffer
- microarchitecture
- reverse-engineering
- cache-timing
- speculative-execution
cve:
- CVE-2017-5715
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1466
  verified_at: '2026-12-21T09:47:29+08:00'
  notes: 已对照原文与图 04/05/06 核对：超线程双实例时序装置（图 05：CLFLUSH 函数指针 + N 个 always-taken 分支 + 同调用点间接调用 + 测测试变量）、注入成功率 >99%；通用 BTB 低 31 位源地址与 8 对 XOR 折叠（图 04 表逐对一致，0x40.0000/0x2000 至 0x4000.0000/0x20.0000）、0x100.0000 与 0x140.2000/0x180.4000 混叠及与 0x180.0000/0x180.8000 可区分；间接调用预测器低 12 位 + BHB、BHB ≥26 个 taken（N=25/26 悬崖）、源/目标仅低 20 位有效、静态/条件/call/ret 同等更新、IRETQ 不入、28 个跳转位翻转推出每次左移 2 位（图 06）、bhb_update uint58_t 伪代码逐行一致。cve CVE-2017-5715 原文明确提及。dedup 仅自身自比，related 为下篇 KVM 攻击卡（不同链，互补）与 btb-poison-flush-reload；卡内无厂商/团队/作者名。未实测。
url: /docs/crypto/side-channel/crypto-side-channel-spectre-v2-branch-predictor-bhb-reverse/
draft: false
kb_aliases:
- 分支预测器内部逆向
- BHB 分支历史缓冲区 测量
- 通用 BTB 源地址混叠 XOR 折叠
- 超线程双实例 分支注入测试
- branch history buffer 移位 2 位
- BTB 别名源地址
---

## 一句话结论

为构造 Spectre v2 分支目标注入，需要先摸清目标 CPU 分支预测器内部：原文用"同一物理核两个超线程实例 + 每次间接调用前 CLFLUSH 函数指针 + 同一调用点间接调用 + 测测试变量缓存命中"的时序装置（注入成功率 >99%），测出该 x86 微架构通用 BTB 只用源地址低 31 位并做 8 对 XOR 折叠、间接调用预测器混入分支历史缓冲区 BHB（≥26 个 taken 分支、每次更新左移 2 位并 XOR 混入、仅源/目标地址低 20 位有效）。

## 原理

- **为什么要逆向**：Spectre v2 要跨上下文控制间接分支目标，必须先知道 BTB 如何用源地址索引出目标（哪些源地址互为别名）、间接调用预测器还吃哪些状态（分支历史），以及历史缓冲区的容量与更新规律。
- **通用预测器**：每个源地址只存一个目标，服务绝对/相对跳转等；只用源指令最后一个字节地址的低 31 位索引，查表前把若干位 XOR 折叠在一起（原文表列 8 对：0x40.0000↔0x2000、0x80.0000↔0x4000、0x100.0000↔0x8000、0x200.0000↔0x1.0000、0x400.0000↔0x2.0000、0x800.0000↔0x4.0000、0x2000.0000↔0x10.0000、0x4000.0000↔0x20.0000）。给出一对折叠位差异的两个源地址即互为别名（0x100.0000 与 0x140.2000、0x180.4000 混淆；与 0x180.0000、0x180.8000 可区分）；别名源地址预测同一目标，说明存的是截断的绝对目标（低 32 位 + 1 位是否跨越 2^32 边界，由源低 31 位决定高位加/减）。
- **间接调用预测器**：输入是源指令地址的低 12 位（首个还是末个字节未确定）或其子集 + BHB 状态；解不出时回落通用预测器。BHB 记录最近 29 个 taken 分支（58 位状态），更新伪代码见 PoC，用于多目标间接调用预测。
- **测试装置**：两个实例分别固定在同一个物理核的两个逻辑核（超线程）上，关 ASLR、同地址同代码。注入实例在同一调用点间接调用"访问测试变量"的函数；测量实例在同一调用点间接调用"测另一进程的测试变量是否被缓存、随后 CLFLUSH"的函数。每次间接调用前 CLFLUSH 内存中的函数指针以拉长推测窗口；调用前插入一串总是 taken 的条件分支（"最近程序行为"）。
- **实测结论**：该装置注入成功率 >99%。BHB 至少存 26 个分支（之前插 N 个总是 taken 跳转：N=25 可区分、误预测 <1%，N=26 分不清、误预测 >99%）；只在内存中搬移代码的结果表明仅源/目标地址低 20 位影响 BHB；静态跳转、条件跳转、call、ret 同等更新，未 taken 的条件分支不更新；计数取源指令最后一个字节地址；IRETQ 不进 BHB（可用于造对 BHB 不可见的程序流）。BHB 不是小历史值列表而像互相混合的大缓冲：模型为旧值左移 + 新信息 XOR 混入；用 28 个总是 taken 跳转作干扰再翻转跳转地址位，目标 0x1、0x2 位与源 0x40、0x80 位影响消歧，且目标 0x1 与源 0x40（或目标 0x2 与源 0x80）同时翻转不生效，推出每次更新左移 2 位、新信息入低位。
- **用途**：拿到这些参数即可构造 BTB 混叠与 BHB 碰撞；BHB 状态可在任意可重复的程序状态（如一次 hypercall 之后）被"倾倒"，用来推算 hypervisor 厂商硬件模块（kvm-<vendor>.ko）加载地址的低 20 位等。
- 原文提醒：处理器内部模型的解释来自观察行为，不一定与真实硬件一致。

## 触发条件

- 能在目标 CPU 上运行两段可绑核的用户态代码（可选同一物理核的两个超线程逻辑核），可执行 clflush/rdtsc；
- 目标分支预测器在超线程间共享（原文测试的微架构如此）；
- ASLR 关闭或地址可控，两实例同址运行同一段代码。

## 利用步骤

1. 两个实例分别绑到同一物理核的两个逻辑核；关 ASLR，保证同一虚拟地址放同一段代码。
2. 注入实例循环："CLFLUSH 函数指针 → N 个总是 taken 的条件分支 → 同一调用点的间接调用"，间接调用落到访问测试变量的函数。
3. 测量实例在同一调用点间接调用"测对方测试变量是否被缓存、再 CLFLUSH"的函数，统计命中率。
4. 扫描 N（区分分支前插入的总是 taken 跳转数），由 N=25/26 的悬崖得出 BHB 容量（≥26 个 taken 分支）。
5. 在内存中搬移代码、改变源/目标地址位，测得 BHB 只看低 20 位源/目标地址；翻转地址位测出通用 BTB 的 8 对 XOR 折叠位。
6. 用 28 个总是 taken 跳转后的位翻转实验确认每次更新左移 2 位与新信息位分配；把结论用于构造 BTB 毒化与 BHB 控制。

## PoC

原文给出的 BHB 更新伪代码（原文标注为推测模型）：

```c
void bhb_update(uint58_t *bhb_state, unsigned long src, unsigned long dst) {
    *bhb_state <<= 2;
    *bhb_state ^= (dst & 0x3f);
    *bhb_state ^= (src & 0xc0) >> 6;
    *bhb_state ^= (src & 0xc00) >> (10 - 2);
    *bhb_state ^= (src & 0xc000) >> (14 - 4);
    *bhb_state ^= (src & 0x30) << (6 - 4);
    *bhb_state ^= (src & 0x300) << (8 - 8);
    *bhb_state ^= (src & 0x3000) >> (12 - 10);
    *bhb_state ^= (src & 0x30000) >> (16 - 12);
    *bhb_state ^= (src & 0xc0000) >> (18 - 14);
}
```

通用预测器 XOR 折叠位对（原表）：

```text
bit A        bit B
0x40.0000    0x2000
0x80.0000    0x4000
0x100.0000   0x8000
0x200.0000   0x1.0000
0x400.0000   0x2.0000
0x800.0000   0x4.0000
0x2000.0000  0x10.0000
0x4000.0000  0x20.0000
```

原文未给出测试程序源码，只有上述伪代码、表格与测试流程。

## 变体与关联

- 同文下篇的 Spectre v2 跨 KVM 攻击（BHB 状态逆向的实际应用）：[[crypto-side-channel-spectre-v2-kvm-guest-host-memory-leak]]；跨进程 BTB 毒化：[[crypto-side-channel-spectre-v2-btb-poison-flush-reload]]。
- 同文变体 1（eBPF 内核读）：[[crypto-side-channel-spectre-v1-ebpf-progmap-tailcall-kernel-read]]。
- 应用：BHB 倾倒定位 kvm-<vendor>.ko 低 20 位；通用 BTB 混叠把搜索空间缩到 15 个别名地址。

## 检测与防御

- 检测：高频 clflush/rdtsc、同调用点间接调用、两进程绑同物理核的侧信道 PoC 特征；原文未给检测方案。
- 防御：分支预测器隔离类缓解（IBRS/IBPB、retpoline、eIBRS）、微码更新、关闭超线程；这些同时削弱逆向与攻击前提。
