# 侧信道

## 这层是什么

时序、功耗、缓存与故障注入。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [AES-128 CPA 相关功耗分析：汉明重量模型逐字节恢复密钥](crypto-side-channel-aes-cpa-hamming-weight.md) | verified | high | 2026-11-06 |
| [CVE-2018-3639 Spectre v4（Speculative Store Bypass）经 eBPF 利用：高延迟地址的存储被投机跳过、后续加载读到旧指针，缓存行编码 bit 的侧信道逐字节泄露内核内存](crypto-side-channel-spectre-v4-ssb-ebpf-speculative-store-bypass-cve-2018-3639.md) | verified | medium | 2026-12-17 |
| [CVE-2019-7308 eBPF Spectre v1 缓解不完整：数组索引有 & index_mask 掩码但指针 ALU 偏移未掩码，慢速 ALU 制造推测窗口 → 投机越界读缓存侧信道泄内核内存](crypto-side-channel-spectre-v1-ebpf-pointer-alu-mask-gap-cve-2019-7308.md) | verified | medium | 2026-12-17 |
| [Sage is_prime 计时侧信道：用小于 103 的小素因子快速失败分支做“整除预言机”，CRT 恢复明文](crypto-side-channel-sage-is-prime-timing-oracle-crt.md) | verified | medium | 2026-11-08 |
| [SCA 模板轨迹分类恢复数据比特：用 0/1 模板与能量轨迹的皮尔逊相关或 SSD 逐条判定](crypto-side-channel-template-trace-bit-classification.md) | verified | high | 2026-12-10 |
| [Spectre v1 边界检查绕过投机执行 + Flush+Reload 侧信道：训练分支预测让 array1[x] 越界投机读，经 array2[secret*512] 缓存行与 __rdtscp 测时逐字节还原内存](crypto-side-channel-spectre-v1-bounds-check-flush-reload-array2-read.md) | verified | medium | 2026-12-21 |
| [Spectre v1（CVE-2017-5753）经 eBPF 读内核内存：prog_map tail_call 投机越界定位地址 + user_mapping_area 2^31 字节别名映射 + 位编码 tail_call 索引缓存时序外泄](crypto-side-channel-spectre-v1-ebpf-progmap-tailcall-kernel-read.md) | verified | medium | 2026-12-21 |
| [Spectre v2 分支目标注入跨 KVM 边界读宿主内核：guest 以间接调用误预测率逐 2bit 逆向 BHB 定位宿主内核模块与 vmlinux，暴力 physmap 得 guest 页宿主虚拟地址，借宿主 eBPF 解释器 __bpf_prog_run 作投机 gadget 经缓存侧信道外泄内存](crypto-side-channel-spectre-v2-kvm-guest-host-memory-leak.md) | verified | medium | 2026-12-21 |
| [Spectre v2 前置逆向：超线程双实例 CLFLUSH 间接调用测时法摸清 x86 分支预测器——通用 BTB 低 31 位源地址 8 对 XOR 混叠、BHB 存 ≥26 个 taken 分支且每次左移 2 位、源/目标仅低 20 位有效](crypto-side-channel-spectre-v2-branch-predictor-bhb-reverse.md) | verified | medium | 2026-12-21 |
| [Spectre V2 跨进程泄露：毒化分支目标预测器让 victim 预测执行 gadget，FLUSH+RELOAD 经共享页还原 secret](crypto-side-channel-spectre-v2-btb-poison-flush-reload.md) | verified | high | 2026-12-14 |
| [VM/白盒 AES 逆向：条件断点记录 VM 写字节/写双字日志识别 ShiftRows 与 9 轮 T 表结构，按 IDA 表数据在 Python 复现并注入第 8 轮故障做 DFA 恢复主密钥](crypto-side-channel-vm-log-reconstruct-whitebox-aes-dfa.md) | verified | high | 2026-12-13 |
| [性能剖析统计泄露作为逐字符口令预言机：按行执行次数爆破登录口令](crypto-side-channel-profiler-exec-count-password-oracle.md) | verified | medium | 2026-12-12 |
| [杀软模拟器检测作布尔预言机：运行时条件拼接 EICAR，借文件被拦截/删除的差异逐字节泄露服务端文件内容](crypto-side-channel-av-emulator-eicar-oracle-file-leak.md) | verified | medium | 2026-12-14 |
| [电磁旁路 DPA 逐字节恢复嵌入式 SoC 的 AES-256 密钥：S-box 查表电磁泄漏 + 汉明距离模型](crypto-side-channel-em-dpa-aes256-soc-key-recovery.md) | verified | medium | 2026-12-22 |
| [白盒 AES 差分故障分析：第 8 轮列混淆注入 + phoenixAES 恢复轮密钥](crypto-side-channel-whitebox-aes-dfa-round8-fault.md) | verified | high | 2026-11-07 |
| [白盒 AES 查表实现指纹识别 + Frida 自动采样故障密文做 DFA 恢复主密钥](crypto-side-channel-whitebox-aes-table-fingerprint-frida-dfa.md) | verified | medium | 2026-11-08 |
| [白盒 AES 的 Python 表复现 DFA：按 v11/v12/v13 查表重建 AAA，倒数第二轮前改一字节生成故障密文并用 phoenixAES 恢复主密钥](crypto-side-channel-whitebox-aes-dfa-python-table-replay.md) | verified | medium | 2026-11-12 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
