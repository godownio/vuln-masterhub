---
id: ctf-reverse-intel-pt-tnt-packet-flag-brute-recovery
title: Intel PT 硬件分支追踪还原爆破循环：perf_event_open 抓 trace 后用 ptdump 解析 TNT 包，按 taken/not-taken 模式逐字节读出 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: intel-pt-tnt-packet-branch-trace-flag-brute-recovery
tags:
- ctf
- reverse
- intel-pt
- perf-event
- tnt-packet
- branch-trace
- side-channel
- brute-force
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1392
  verified_at: '2026-12-19T18:54:55+08:00'
  notes: 已对照原文核对：父进程 sched_setaffinity 绑核、perf_event_open（/sys/bus/event_source/devices/intel_pt/type）+mmap 写 packet/sideband、ptdump --no-pad --no-cyc --no-timing --pt packet 解码、TIP 地址定位 open/lseek/strlen 返回、tnt.8 输出样例、以及按 ! . 模式切分脚本均与原文一致。审阅时修正了一处机制表述：命中时本轮是内层 jle taken→jz taken（跳到 loc_400804 跳过循环条件）→外层 jl taken 的连续 3 个 taken（原文“内层for跳转为真”），已排除原先“jle 变 not-taken”的错误写法并同步草稿。dedup 复跑仅命中自身（trigram 1.0）。未实机验证 ptdump 输出。
url: /docs/ctf/reverse/ctf-reverse-intel-pt-tnt-packet-flag-brute-recovery/
draft: false
kb_aliases:
- Intel PT TNT 包还原 flag
- TNT 条件跳转包爆破
- ptdump 解码 Intel PT
- perf_event_open intel_pt trace
- TNT taken not-taken 模式
- 分支追踪侧信道还原比较次数
---

## 一句话结论

当题目给的是一段 `perf_event_open` 抓下来的 Intel PT trace（`packet` 文件）而不是程序的直接输出时，用 `ptdump` 把包里记录的 TNT（Taken/Not-taken）条件跳转位流解出来，就能还原被 trace 程序里「逐字节爆破 flag」内层比较循环的执行路径：`cmp eax,[rbp+var_18]` 后的 `jz` 是否 taken 决定 TNT 位，未命中时每次内层迭代固定记两个条件跳转、命中时记三个跳转后进入下一字节，因此按 TNT 模式切分即可逐字节还原出 flag。

## 原理

- **题目结构**：父进程 fork 出子进程执行 `pt`，父进程 `sched_setaffinity` 把子进程限定在一个 CPU 上，再调 `perf_event_open`（从 `/sys/bus/event_source/devices/intel_pt/type` 取 PMU 类型）并 `mmap` 缓冲区，把子进程的 Intel PT 输出写成 `packet`（另有 sideband）文件；`pt` 本身只是打开 flag 文件、对每个字节从 `0x20` 到 `0x7e` 逐个比较的爆破循环。
- **Intel PT 与包类型**：Intel PT 是硬件级分支追踪，不靠软件插桩；参考 Intel SDM 第 35 章：TNT（Taken/Not-taken）包记录最近若干次条件跳转/压缩 RET 的结果（短 TNT 1–6 位、长 TNT 47 位，每位 `1`=taken、`0`=not-taken，最后一个有效位后跟 stop bit 并补 0），`tnt.8` 表示 8 次跳转结果；TIP 类包记录长跳转目标地址，TIP.PGE/TIP.PGD 开关跳转记录；**无条件 jmp 不进 TNT**。
- **解码定位**：`ptdump --no-pad --no-cyc --no-timing --pt packet` 把 packet 转成可读文本。先从 TIP 地址认出执行流（`open`/`lseek`/`strlen` 的返回地址依次落在 main 内），找到 `strlen` 返回后紧接的爆破循环；例如 `0x4007CC` 后的 `cmp eax,[rbp+var_18]; jz short loc_400804`（命中）、内层 `cmp [rbp+var_18],0x7e; jle ...`（继续）与外层 `cmp eax,[rbp+var_14]; jl ...`（下一字节）。
- **TNT 模式 → 字符**：未命中时，内层每轮记录两个条件跳转（内层继续判断 + `jz` not-taken），TNT 位流呈固定交替模式；当 `jz` taken（该字节等于当前 `var_18`）时，本轮条件跳转为内层 `jle` taken（进入循环体）、`jz` taken（命中，直接跳到 loc_400804 跳过循环条件检查）、外层 `jl` taken（继续下一字节），连续 3 个 taken，一共记录 3 次跳转后进入下一字节。而 `var_18` 从 `0x20` 起步每次未命中 `+1`，所以「命中前发生了多少次未命中」就是字符的 ASCII 码。
- **切分算法**：把 ptdump 的 TNT 字符串拼接后，识别「两跳一组的未命中模式」就 `j += 1` 前进到下一候选字符；识别到「三跳的命中模式」就输出 `chr(j)` 并把 `j` 复位到 `0x20`，继续下一个字节。
- **边界**：宿主机 CPU/内核需支持 Intel PT 且允许 `perf_event_open`；TNT 不记录无条件跳转，需对照汇编判断哪些条件分支被记录；trace 溢出丢包会让位流错位；模式判定依赖该循环的具体跳转布局，换编译器/优化级别需重新对照汇编。

## 触发条件

- 题目提供 Intel PT 的 trace 包（或可自行以 `perf_event_open` + `intel_pt` PMU 采集被 trace 程序）；
- 被 trace 程序包含可被分支记录观测的逐字节比较/爆破循环（如 `flag[i] == c` 的 `cmp` + 条件跳转），且比较结果直接决定分支走向；
- 有 `ptdump`（processor-trace）等 Intel PT 解码工具与对应的 `pt` 二进制/符号可供对照。

## 利用步骤

1. 逆向启动程序：确认子进程执行的 `pt`、`perf_event_open` 用的 `intel_pt` type，以及输出 `packet`/`sideband` 文件。
2. 用 `ptdump --no-pad --no-cyc --no-timing --pt packet` 解码，先看 TIP 记录定位各已知函数返回地址（`open`、`lseek`、`strlen` 等）。
3. 在 IDA 里看 `strlen` 返回后的爆破循环汇编，标出内层判断、命中 `jz`、外层判断这三处条件跳转与 `var_18`（0x20 起）的对应关系。
4. 从 ptdump 输出里截取该循环阶段的 TNT 位流（`!!.!.!`、`.!.!.!` 之类），去掉首字符后按「未命中 +1 / 命中记字符并复位」切分。
5. 运行脚本输出所有字符，即得 flag。

## PoC

```python
# flow.txt：ptdump 输出中跟随 strlen 返回之后的 tnt 位流（按行拼接）
flow = ""
for line in open("flow.txt"):
    flow += line.rstrip()
flow = flow[1:]

i, j, res = 0, ord(' '), []
while i < len(flow) - 1:
    if flow[i] == '!' and flow[i+1] == '.':
        # 未命中：内层继续，当前候选字符 +1
        j += 1
        i += 2
    else:
        # 命中模式（3 次跳转）：记录该字节，候选字符复位到 0x20
        res.append(chr(j))
        j = ord(' ')
        i += 3

print("".join(res))
```

```text
# 解码命令
ptdump --no-pad --no-cyc --no-timing --pt packet
# 输出示例（tnt.8 行）
00000000000052f1  tnt.8      !!.!.!
00000000000052f4  tnt.8      .!.!.!
```

## 变体与关联

- 关联：[[ctf-reverse-branch-counter-fingerprint-oracle-char-brute]]（另一种以「执行路径信息」为 oracle 的字符爆破：输出分支计数表，不依赖硬件 trace）。
- 变体：TNT 只覆盖条件跳转；若比较被编译成 `cmov`/`setcc`（无分支）则 TNT 无信号，需改用其他包或题目会提供可观测分支；长跳转由 TIP 记录。
- 变体：不限于爆破 flag——任何由条件分支决定次数/方向的秘密相关计算（逐位比较、strcmp 类循环、循环次数与密钥相关）都可用 TNT 位流做分支侧信道还原。
- 边界：不同循环布局（外层/内层条件不同、是否有短路）需要重新建立模式到语义的映射；trace 丢包或未对齐会使解析错位。

## 检测与防御

- **出题/防护**：不要把原始 Intel PT trace 直接交给选手；关闭或限制 `perf_event_open`（`perf_event_paranoid`、capability 控制），避免普通用户采集 Intel PT。
- **代码层**：比较逻辑改用常数时间/无分支实现（`cmov`、位运算掩码），避免「匹配位置/比较次数」通过条件跳转泄露。
- **分析侧**：解码时先校验 TNT 位流完整性与地址对齐；结合 TIP 定位函数边界再切分窗口，避免把其它函数的分支混入。
