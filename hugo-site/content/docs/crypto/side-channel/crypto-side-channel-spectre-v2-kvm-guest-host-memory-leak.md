---
id: crypto-side-channel-spectre-v2-kvm-guest-host-memory-leak
title: Spectre v2 分支目标注入跨 KVM 边界读宿主内核：guest 以间接调用误预测率逐 2bit 逆向 BHB 定位宿主内核模块与 vmlinux，暴力 physmap 得 guest 页宿主虚拟地址，借宿主 eBPF 解释器 __bpf_prog_run 作投机 gadget 经缓存侧信道外泄内存
type: scenario
domain: crypto
path: crypto/side-channel
technique: spectre-v2-kvm-guest-host-memory-leak
tags:
- crypto
- side-channel
- spectre
- cve-2017-5715
- kvm
- virtualization
- speculative-execution
- btb
- branch-history-buffer
- ebpf
- flush-reload
- cache-timing
cve:
- CVE-2017-5715
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1463
  verified_at: '2026-12-21T08:03:44+08:00'
  notes: 已对照原文全文与2张配图核对：变体2分支目标注入从KVM guest读宿主内核的机制与步骤（BHB 2bit步进逆向定位kvm-<vendor>.ko低20位、BTB源地址泄漏定位kvm.ko与vmlinux共512候选、二分法解16别名、25600页L3驱逐集、physmap 1GiB对齐128PiB内暴力、eBPF解释器__bpf_prog_run作投机gadget）与原文一致；两段gadget反汇编与原文一致（断行字节已归并）；模块名已以kvm-<vendor>.ko匿名化，无厂商/团队/作者名入卡；affected_versions留空正确（原文未给版本区间）；CVE-2017-5715为公开漏洞映射（分支目标注入即Spectre variant 2），原文未写编号，非原文信息；dedup与库内跨进程Spectre v2卡为不同链（本条为KVM guest到宿主内核并多出BHB逆向/VMCALL/physmap暴力/eBPF gadget），dedup_review成立；原文仅给gadget与流程、无完整PoC代码与最终输出，卡内已如实注明。
url: /docs/crypto/side-channel/crypto-side-channel-spectre-v2-kvm-guest-host-memory-leak/
draft: false
kb_aliases:
- Spectre v2 KVM guest 读宿主内存
- 分支目标注入 跨虚拟机
- BHB 逆向 误预测率预言机
- 分支历史缓冲区 状态泄漏
- physmap 暴力枚举
- eBPF 解释器 投机 gadget
- __bpf_prog_run gadget
- 变体2 分支目标注入
---

# 一句话结论

KVM 虚拟机内的攻击者利用分支目标注入（Spectre v2 的变体2）跨 VM 边界读取宿主内核内存：先以 VMCALL 之后的间接调用误预测率作 2bit 预言机逆向分支历史缓冲区（BHB）状态，得到宿主 KVM 硬件模块 `kvm-<vendor>.ko` 地址低 20 位；再用通用 BTB 的源地址泄漏定位 `kvm.ko` 与 `vmlinux`；用 guest 退出后仍残留 guest 可控值的 R8–R11 做投机加载 gadget，先暴力物理地址、再暴力 1GiB 对齐的 physmap 基址得到 guest 页的宿主虚拟地址；最后把宿主内核内置的 eBPF 解释器 `__bpf_prog_run` 当投机 gadget（`mov rsi,r9; call [r8+0xb0]`），在宿主内核中执行未验证 eBPF 字节码把数据编码进缓存，再经 FLUSH+RELOAD 取回。

# 原理

- **跨 VM 的分支目标注入**：分支目标预测器（BTB/BHB）在同一物理核上跨特权级/跨 VM 共享；攻击者在 guest 内控制分支历史并训练 BTB 后，guest 退出进入宿主内核时宿主内核的间接调用会按预测执行攻击者选定的 gadget，把宿主内存内容带入缓存，再由 guest 侧测缓存时序读取。原文指出 guest 退出后的第一个间接调用处 R8–R11 仍带 guest 可控值，可用"从 R8 指定地址简单加载"的 gadget。
- **逆向泄漏 BHB 状态（定位 kvm-<vendor>.ko）**：guest 进入后的 BHB 状态可被转出。构造带两个目标的间接调用，用"一个目标加载某缓存行、另一个检查同一缓存行是否被加载"测量误预测率，BHB 状态以 2 位步长泄漏：N=29 且受控 BHB 值为 0 时（VMCALL 产生的历史项全为 0）误预测率高发；N=28 时测试 {0,1,2,3}<<(28*2) 四种可能确定哪组正确，再按 {0|1|2|3}<<(28*2) | (history_buffer_for(N+1)>>2) 递推减小 N，直至 N=0 得到完整 BHB 值。受控历史可由用户态一串受控分支写入，或由 VMCALL 后紧跟 N 个源/目标地址位全零的分支产生。对 kvm-<vendor>.ko 加载地址第 12..19 位逐个猜测，结合进入 guest 前最后 8 个分支的已知偏移算出 BHB 低 16 位期望值，与泄漏值比对即得该模块地址低 20 位。
- **定位 kvm.ko 与 vmlinux**：每次 VMCALL 都会把 kvm.ko→kvm-<vendor>.ko 的间接调用插入通用分支预测器 BTB，其源地址从 BTB 泄漏。kvm.ko 位于 0xffffffffc0000000–0xffffffffc4000000、页对齐（0x1000），按通用预测器混叠特性有 2^4-1=15 个别名地址，搜索空间从 0x4000 缩到 1024。把"按指定寄存器加载数据"的代码放到所有可能调用目标（kvm-<vendor>.ko 泄漏低 20 位 + 模块内偏移 + 2^20 的倍数）、在所有可能调用源放间接调用，交替 VMCALL 与随机 BHB 状态的非别名间接调用，可缩到 2^16 个候选。vmlinux 用 vmlinux→kvm.ko 的间接调用同理确定（2MiB 对齐、1GiB 随机化范围，仅 512 个候选）；简单 VMCALL 不触发该调用，故用模拟串口状态寄存器的端口 I/O（常见图形化虚拟机管理器创建的 VM 默认配置）诱发。kvm.ko 的 16 个别名加载地址用二分法：在多个候选目标放代码，视哪个实例被投机执行而加载两条缓存行之一，检测哪条被加载。
- **识别缓存集与 guest 页的宿主虚拟地址**：FLUSH+RELOAD 需要 guest 页的宿主内核虚拟地址。PoC 假定 guest 不能用大页，先分配 25600 页，用随机子集法找出与 4KiB 页边界对齐的所有 L3 缓存集的驱逐集（反复访问子集内缓存行、看是否总被缓存以缩减子集，再用新驱逐集驱逐未分类缓存行判断是否同集）。宿主 physmap 映射所有物理内存（含 guest 内存），基址在 128PiB 区域内按 1GiB 对齐随机化；直接暴力 guest 页宿主地址太慢（原文估算 12000 次成功注入/秒、30 个并行 guest 页约需一天）。故分解为两步：先用物理地址加载 gadget 暴力物理地址，再暴力 1GiB 对齐的 physmap 基址；`page_offset_base` 是 physmap 起始地址，可由该 gadget 经 R9 设置读到。原文实验还发现随机驱逐集也能工作（推测是 L1D/L2 驱逐效应已足够让部分指令值被投机执行）。
- **用 eBPF 解释器做数据外泄 gadget**：在宿主内核文本里拼装数据泄漏 gadget 很繁琐，原文改用宿主内核内置的 eBPF 解释器：`static unsigned int __bpf_prog_run(void *ctx, const struct bpf_insn *insn)`。第二个参数指向"已静态预验证"的 eBPF 指令数组，函数本身不再做类型检查/边界检查；第一个参数只作为初始模拟寄存器状态的一部分。解释器提供多个 64 位模拟寄存器、64 位立即数写入模拟寄存器、从模拟寄存器中的地址读内存、位运算（含移位）与算术运算。调用入口 gadget 为 `mov rsi,r9; call [r8+0xb0]`。把 R8、R9 指向 physmap 中 guest 自有页面的映射，即可在宿主内核中投机执行任意未验证 eBPF 字节码，再用相对简单的字节码把数据泄漏到缓存（FLUSH+RELOAD 读回）。guest 内无法合法调用它，但宿主内核文本中存在这段代码就足以当 ROP 式 gadget 用。

# 触发条件

- 处理器分支预测器未做跨特权级/跨 VM 隔离，或未启用对应缓解（IBRS/IBPB、retpoline、微码/内核补丁等）。
- 攻击者能在 KVM guest 内执行代码；宿主为 x86-64 Linux，已加载 kvm.ko 与 kvm-<vendor>.ko，且内核文本中包含 eBPF 解释器（`__bpf_prog_run`）。
- PoC 含大量硬编码地址/偏移，只针对特定内核（原文参考为 4.9.30 打包内核，linux-image-4.9.0-3-amd64 4.9.30-2+deb9u2），其他版本需重定位 gadget。
- guest 内可用 `clflush`/`rdtsc` 做 FLUSH+RELOAD 计时；PoC 假定 guest 不使用大页。
- 原文未给出受影响处理器/内核版本区间。

# 利用步骤

1. 在 guest 内用受控 BHB 写入（用户态受控分支序列或 VMCALL + N 个全零历史分支）加间接调用误预测率测量，N=29→0 递推逆向 BHB 状态，猜 kvm-<vendor>.ko 加载地址第 12..19 位，得低 20 位。
2. 用 kvm.ko→kvm-<vendor>.ko 间接调用的 BTB 源地址泄漏定位 kvm.ko（混叠 + 搜索空间缩减，2^16 候选）；再用 vmlinux→kvm.ko 间接调用（经模拟串口端口 I/O 诱发）定位 vmlinux（512 候选）。
3. 二分法确定 kvm.ko 的 16 个别名地址中哪个真实。
4. 分配 25600 页并识别对齐 4KiB 的 L3 驱逐集；选一个可用的驱逐集（原文实验随机集也可）。
5. 布置 R8 可控值的投机加载 gadget：先暴力物理地址（分解步骤），再暴力 1GiB 对齐的 physmap 基址，得到 guest 页的宿主虚拟地址。
6. 把 R8/R9 指向 physmap 中 guest 自有页，借 `mov rsi,r9; call [r8+0xb0]` 调用宿主 `__bpf_prog_run`，投机执行放在 guest 页中的 eBPF 字节码，把宿主内存读值编码进缓存。
7. guest 侧 FLUSH+RELOAD 逐缓存行测时，还原数据。

# PoC

原文未给完整 PoC 代码与最终泄漏结果输出（本篇为系列下篇），只给出以下关键 gadget 与流程。

物理地址/physmap 基址加载 gadget（可经 R9 设置读到 `page_offset_base`）：

```text
ffffffff810a9def:  4c 89 c0                 mov    rax,r8
ffffffff810a9df2:  4d 63 f9                 movsxd r15,r9d
ffffffff810a9df5:  4e 8b 04 fd c0 b3 a6 81  mov    r8,QWORD PTR [r15*8-0x7e594c40]
ffffffff810a9dfd:  4a 8d 3c 00              lea    rdi,[rax+r8*1]
ffffffff810a9e01:  4d 8b a4 00 f8 00 00 00  mov    r12,QWORD PTR [r8+rax*1+0xf8]
```

调用宿主 eBPF 解释器入口的 gadget：

```text
ffffffff81514edd:  4c 89 ce                 mov    rsi,r9
ffffffff81514ee0:  41 ff 90 b0 00 00 00     call   QWORD PTR [r8+0xb0]
```

eBPF 解释器入口签名：

```c
static unsigned int __bpf_prog_run(void *ctx, const struct bpf_insn *insn)
```

说明：以上地址属于原文所针对的固定内核构建（含硬编码偏移），换内核需重新定位；原文未提供 eBPF 字节码与计时代码细节。

# 变体与关联

- 库内既有 Spectre v2 跨进程卡 [[crypto-side-channel-spectre-v2-btb-poison-flush-reload]]：同一漏洞（分支目标注入；公开编号 CVE-2017-5715，原文未写编号，为公开标准映射），但那条是用户态跨进程（同虚拟地址训练 BTB + 共享页 ProbeTable + FLUSH+RELOAD）；本卡是 KVM guest→宿主内核，多了 BHB 逆向、VMCALL、physmap 暴力、eBPF 解释器 gadget，环境与中间手法明显不同。
- 同族：[[crypto-side-channel-spectre-v1-ebpf-pointer-alu-mask-gap-cve-2019-7308]]（Spectre v1，eBPF 指针 ALU 掩码缺口）、[[crypto-side-channel-spectre-v4-ssb-ebpf-speculative-store-bypass-cve-2018-3639]]（Spectre v4，eBPF 投机存储绕过）。
- 变体3（恶意数据缓存加载）：原文只给外部博文指引和若干补充观察——权限检查可能不在内存→寄存器读取的关键路径上，读结果先就绪、权限检查异步执行并在重排序缓冲区置位抛异常；可在高延迟误预测分支后执行该加载以避免缺页，或拉长读取与异常之间的延迟扩大投机窗口；系统调用后用 prefetch 指令会使攻击失效（原因不明）；读内核地址在缓存不足时可能返回全零，未映射内存则无结果。本篇无完整步骤与 PoC，未单独建卡。
- 原文「进一步研究」一节（无数据缓存时序的泄露、其他微架构、其他 JIT 引擎、更高效扫描宿主虚拟地址与缓存集、倾倒完整 BTB 状态、更高效 gadget、return 预测器、间接调用预测器泄露等）均为未经测试的想法，未建卡。
- 缓解：IBRS/IBPB、retpoline、微码/内核补丁、关超线程/核心隔离、云上按租户隔离物理核；eBPF 解释器是宿主文本段内现成 gadget，只能靠预测器隔离与访存隔离缓解。

# 检测与防御

- 检测：guest 内高频 VMCALL、密集 IRETQ/RET 序列、规律性 `clflush`/`rdtsc` 计时，以及一次性分配大量页面（如 25600 页）做驱逐集测试；宿主侧看 VM exit 频率异常、guest 内计时指令异常密集。原文未给检测方案，此处为基于手法的通用建议。
- 防御：启用 CPU 微码与内核的 Spectre v2 缓解（IBRS/IBPB、retpoline、eIBRS 等）；保证 hypervisor 与 guest、跨租户间的分支预测器隔离（厂商缓解、物理核隔离、关闭超线程）；对高敏感负载不与不可信租户同机；限制内核 eBPF 解释器在文本段的可被投机调用面较困难，根本仍靠预测器隔离。
- 原文说明：这属于处理器微架构设计问题（原文附有 CPU 厂商声明与文献，未入卡）。
