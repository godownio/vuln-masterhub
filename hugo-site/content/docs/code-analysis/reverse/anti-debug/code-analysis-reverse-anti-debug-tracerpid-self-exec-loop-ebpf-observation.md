---
id: code-analysis-reverse-anti-debug-tracerpid-self-exec-loop-ebpf-observation
title: Linux 样本 TracerPid 反调试的自 exec 空转对抗：被 ptrace 附加后毫秒级重复 exec 自身伪造“什么都没做”，换 eBPF tracepoint 观测（TracerPid=0）即失效，exec 频率可作检测
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: tracerpid-self-exec-loop-ebpf-observation
tags:
- anti-debug
- tracerpid
- ptrace
- strace
- ebpf
- bpftrace
- auditd
- execve
- evasion
- linux
- go
- malware
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1550
  verified_at: '2026-12-25T21:03:00+08:00'
  notes: 已对照原文与截图核对：TracerPid 反调试、strace 下自 exec 空转（毫秒级、零文件零网络、同 PID）、eBPF tracepoint 不设 TracerPid、同路径 10 秒 execve >50 次判据、utime/rchar/task 三指标矛盾均一致；原文样本 hash 已改为占位说明（IOC 清理）。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-tracerpid-self-exec-loop-ebpf-observation/
draft: false
kb_aliases:
- TracerPid 自 exec 空转
- 自 exec 循环反调试
- execve 自循环
- strace 反调试对抗
- bpftrace sys_enter_execve
- 观测位置对抗
- exec 频率检测
- eBPF 绕过反调试
- TracerPid 反反调试
---

## 一句话结论

某 Go IoT 僵尸网络样本（CatStorm/Bot）读 `/proc/self/status` 的 `TracerPid` 做反调试：被 `strace`/`ltrace` 等 ptrace 附加后**不退出**，而是进入 `execve` 自循环——几十秒内毫秒级间隔重复 exec 自身上千次，期间零文件操作、零网络、复用同一 PID，让只靠 strace 的观测者得出“样本什么都没做”的假结论；改用不建立 ptrace 关系的内核 tracepoint（`bpftrace` 的 `syscalls:sys_enter_execve` / auditd execve 审计）观测时 `TracerPid` 恒为 0，样本照常执行主逻辑，且“同一路径 10 秒内 execve 超过 50 次”本身可作反调试行为的检测规则。

## 原理

- **检测面**：样本只认 `ptrace` 关系——`/proc/self/status` 的 `TracerPid` 仅在被调试器/`strace`/`ltrace` 用 `ptrace(PTRACE_ATTACH)` 附加时非 0。二进制里存在 `/proc/self/status` 字符串（按 basename 变体做确认）。eBPF / bpftrace 挂在内核 tracepoint 上，不与被观测进程建立 ptrace 关系，`TracerPid` 保持 0，样本的这套判定完全不触发——“对抗失效不是工具强弱，而是观测位置变了”。
- **对抗形态（自 exec 空转）**：实测对比——直接运行：百毫秒级内退出并留下后台进程；`strace -f` 附加：进入 execve 自循环，几十秒内重复 exec 自身约上千次、间隔毫秒级、零文件操作、零网络。因为 `execve` 替换的是同一进程映像（同 PID），在没有新进程、没有文件/网络系统调用的情况下，strace 下看起来就是“反复加载自身”，行为人会误判样本无实质行为，与真实行为相反。
- **为什么 PID 类指标无效**：execve 复用同一 PID、不产生新进程，PID 分配速率、`ns_last_pid` 增长这类指标对纯自 exec 完全无效（这是常见写错点）。自 exec 的真正痕迹在别处：每次 exec 都要重新映射映像、重跑运行时初始化，该 PID 的 `utime` 高速累积，同时 `/proc/<pid>/io` 的 `rchar`/`wchar` 近零、`/proc/<pid>/task` 线程数不增、子进程数不增。“CPU 吃满却不干活、也不生儿子”这组矛盾足以把它与 fork 炸弹/正常服务区分开。
- **为何是“错误的观测位置”**：样本并不阻止观测，而是让分析者在 strace 位置得到一份自洽的假结论；换 eBPF 位置，同一二进制每秒数十次 exec 的真相立刻暴露。这是“检测方与被检测方争夺观测点”的典型案例。
- **样本自身**：`strip` 后无 `.symtab`，Go `pclntab` 仍可 `strings` 出函数名（`catstorm/Bot/process.Hide`、`Protect`、`StartKiller` 等）；反调试逻辑位于其进程自保代码中，与持久化、自删除同一包。

## 触发条件

- 目标为带 `TracerPid` 反调试的 Linux ELF（本文样本为 Go 1.24.0 静态编译、CGO_ENABLED=0）。
- 分析方使用 `strace`/`ltrace`/`gdb` 等 ptrace 方式附加（触发自 exec 循环）；或防守方使用 eBPF/auditd 内核观测（不触发，可看到真实行为）。
- 目标内核支持 tracepoint（bpftrace 的 `tracepoint:syscalls:sys_enter_execve`）或 auditd 的 execve 审计。
- 检测阈值需按环境标定（原文：同一路径 10 秒 > 50 次为判据；正常服务个位数）。

## 利用步骤

1. 静态定位反调试：`strings` 查 `/proc/self/status`、`TracerPid`（Go 样本可用 `strings -a $S | grep -oE 'catstorm/Bot/(process|Methods)\.[A-Za-z0-9_]+'` 先把函数名恢复出来）。
2. 对照实验：直接运行看是否短命退出并留后台进程；`strace -f ./sample full` 看是否进入 execve 自循环（零文件、零网络）。
3. 换观测位置（绕过）：用 `bpftrace` 在 `syscall:sys_enter_execve` 上按文件名计数，或先用 `bpftrace -e 'tracepoint:syscalls:sys_enter_execve { ... }'` 统计 10 秒窗口；eBPF 不设 TracerPid → 样本按正常路径运行，此时观察到的才是真实行为。
4. 判读：同一路径 10 秒内 execve > 50 次 → 判为自 exec 空转（反调试在生效）；同时可看 `/proc/<pid>/stat` utime 与 `/proc/<pid>/io` rchar、`/proc/<pid>/task` 数量三者矛盾。
5. 检测落地：bpftrace 脚本/auditd 规则常驻或按需开启，作为主机侧“反调试行为”告警。

## PoC

```bash
# 方案一：bpftrace 内核 tracepoint（推荐；不建立 ptrace，TracerPid 恒 0）
bpftrace -e '
tracepoint:syscalls:sys_enter_execve {
  @cnt[str(args->filename)] = count();
}
interval:s:10 { print(@cnt); clear(@cnt); }
'
# 判据：同一路径 10 秒内 > 50 次 —— 正常服务重启是个位数
```

```bash
# 方案二：auditd（无 eBPF 的老内核 / IoT 环境）
auditctl -a always,exit -F arch=b64 -S execve -k execwatch
ausearch -k execwatch --start recent | grep -c 'execve'
```

```bash
# 方案三：零依赖兜底 —— CPU 累积 / IO / 线程数三者对照（对已判为可疑的 PID）
pid=<pid>; f=/proc/$pid
c1=$(awk '{print $14+$15}' $f/stat); r1=$(awk '/^rchar/{print $2}' $f/io 2>/dev/null); n1=$(ls $f/task | wc -l)
sleep 10
c2=$(awk '{print $14+$15}' $f/stat); r2=$(awk '/^rchar/{print $2}' $f/io 2>/dev/null); n2=$(ls $f/task | wc -l)
echo "CPU tick +$((c2-c1))  读字节 +$((r2-r1))  线程 $n1->$n2"
# HZ=100 时 10 秒 CPU tick > 200 而 rchar 近零、线程数不变 → 自 exec 空转
```

## 变体与关联

- **同类 TracerPid 检测（退出型）**：[[code-analysis-reverse-anti-debug-linux-sandbox-environment-probes]]（Linux 反沙箱/反调试：ptrace(TRACEME)、TracerPid、LD_PRELOAD、父进程与资源评分，命中后退出或无害行为）——本卡是其“不退出、自 exec 空转伪造观测”的变体，并给出 eBPF 观测绕过与 exec 频率检测。
- **strace 规避相关**：[[pentest-c2-linux-io-uring-audit-strace-bypass-exfil]]（利用 io_uring 绕过 strace 观测）、[[defense-detection-linux-memfd-fileless-process]]（memfd 进程检测也用 bpftrace/auditd 观测位置）。
- **样本出处**：CatStorm（Go IoT 僵尸网络）样本（原文附录给出 SHA256，此处不收录真实 IOC）；其持久化、自删除见同批卡（[[pentest-persistence-linux-systemd-cron-profile-six-path-botnet]]、[[pentest-persistence-linux-self-delete-copy-exec-unlink-basename-comm]]）。
- **边界**：样本只对 ptrace 关系敏感，对 eBPF/auditd 不感知；若恶意样本同时检测 `bpf()` 系统调用或 perf_event_open 则需换其他观测（内核模块/hardware breakpoint 等）；阈值 50 次/10 秒为经验值，需按环境标定。

## 检测与防御

- **检测（反调试行为）**：bpftrace/auditd 统计同一二进制路径 execve 频率，10 秒窗口 >50 次告警；`/proc/<pid>/stat` utime 高速累积而 `/proc/<pid>/io` rchar 近零、`/proc/<pid>/task` 数不变；短生命周期进程在 strace/调试器下“只 exec 不干活”的日志。
- **检测（样本）**：Go 样本 `strings` 含 `/proc/self/status`、`TracerPid` 且函数名含 `Protect`/`StartKiller` 等反调试/自保符号；见同批 YARA/主机排查卡。
- **分析防御（对抗反调试）**：不要只依赖 `strace` 单一观测位置；优先 eBPF tracepoint / auditd；分析前记录基线 exec 频率；对短命样本开启内核态持续观测（样本可能只活几秒）。生产/主机侧：在关键服务器上用 auditd 或 eBPF 常驻监控 execve 异常频率，怀疑被反调试对抗时立即换观测点复核。
- **边界**：eBPF 需要内核支持与权限（root/CAP_BPF）；老 IoT/容器内核可能退化为 auditd 或 /proc 轮询；样本若对内核探针/BPF 做检测，需进一步换观测方式。
