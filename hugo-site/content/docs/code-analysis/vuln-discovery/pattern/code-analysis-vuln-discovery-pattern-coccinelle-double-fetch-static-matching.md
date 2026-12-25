---
id: code-analysis-vuln-discovery-pattern-coccinelle-double-fetch-static-matching
title: Coccinelle 静态模式匹配挖 Linux/FreeBSD 内核 double fetch：trans_func 两次取数 + Rule0-5 精化规则，覆盖 type selection/size checking/shallow copy
type: scenario
domain: code-analysis
path: code-analysis/vuln-discovery/pattern
technique: coccinelle-double-fetch-pattern-matching
tags:
- vuln-discovery
- static-analysis
- coccinelle
- double-fetch
- kernel
- linux
- pattern-matching
- toctou
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1293
  verified_at: '2026-12-15T06:40:23+08:00'
  notes: 已对照原文及8图核对：三类 double fetch 模式与 CVE-2016-6480/6130 代码行号、Rule0-5 规则图、工具目录/流程、DEADLINE 与防御建议均一致；dedup 均 related/new 非同链；path code-analysis/vuln-discovery/pattern、domain=code-analysis；无赛事名；无 sources。
url: /docs/code-analysis/vuln-discovery/pattern/code-analysis-vuln-discovery-pattern-coccinelle-double-fetch-static-matching/
draft: false
kb_aliases:
- double fetch 静态模式匹配
- Coccinelle 找 double fetch
- 内核 double fetch 挖掘
- trans_func 两次取数模式
- type selection double fetch
- size checking double fetch
- shallow copy double fetch
- Rule0 Rule1 Rule2 Rule3 Rule4 Rule5
---

## 一句话结论

Linux/FreeBSD 内核里一类典型 TOCTOU——double fetch（同一用户指针被两次取数，期间用户线程可改数据）——可用 Coccinelle 做静态模式匹配自动挖：把 `get_user/__get_user/copy_from_user/__copy_from_user` 记为 `trans_func`，Rule 0 匹配"对同一地址两次 trans_func"，再用 5 条精化规则（指针两次之间未变 / 指针别名 / 显式类型转换 / 元素取数与整体取数组合 / 循环涉及）提高精度；扫描结果写 result.txt、候选源文件拷到 outcome 目录供人工复核。该论文方法在 Linux 内核中找出 6 个新的 double fetch 漏洞。

## 原理

- **double fetch 是什么**：内核从用户态取数据后，检查与使用之间用户线程能改内存（TOCTOU）。内核常用"先取 header 校验 → 再取整条消息使用"的两段式，若两次都从用户指针取数且后续用的是第二次的数据，攻击者就能在两次之间改掉类型/长度/指针，绕过检查。
- **三类可匹配的漏洞模式**：
  - **type selection**：先取消息头 `type` 做 switch 条件，各 case 里再第二次 copy 整个消息。若后面不再用第一次的 type 值，不一定成洞（示例 `cxgb_extension_ioctl`：第 2136 行 `copy_from_user(&cmd, useraddr, sizeof(cmd))` → switch(cmd) → 2149/2292/2355 行再次 `copy_from_user(&t/&edata/&m, useraddr, sizeof(...))`；后续没用 cmd，未成洞）。
  - **size checking**：先取头校验 size，按 size 分配本地缓冲，再第二次 copy 整消息（含头），之后还用第二次数据里的 Size → 可改（示例 `ioctl_send_fib` / CVE-2016-6480：第 81 行首次 `copy_from_user(kfib, arg, sizeof(...))` 取 `header.Size/Command` 算 size，第 116 行再次 `copy_from_user(kfib, arg, size)`，121/129/130 行继续用 `kfib->header.Command/Size`）。
  - **shallow copy**：把"含指向用户缓冲指针"的用户结构 copy 进内核（浅拷贝），再经该指针第二次 copy 内层数据；外层长度被改则内外不一致（示例 `sclp_ctl_ioctl_sccb` / CVE-2016-6130：61 行 `copy_from_user(&ctl_sccb, user_erea, sizeof(ctl_sccb))` → 68 行按 `ctl_sccb.sccb` 拷贝 sccb 头 → 72 行检查 → 74 行按 `sccb->length` 拷贝整消息 → 81 行 copy_to_user；74 与 81 的 length 来自 74 的拷贝，68→74 间可改）。
- **匹配规则（Coccinelle，pattern_match_linux.cocci / pattern_match_freebsd.cocci）**：
  - Rule 0（basic）：同一地址两次 trans_func 调用（`trans_func(dst1, src) ... trans_func(dst2, src)`）。
  - Rule 1（no pointer change）：两次 fetch 之间源指针不得变化——出现 `src += offset` / `src ++` / `src = ptr` 及对应减法即不算 double fetch（排除）。
  - Rule 2（pointer aliasing）：`p = src; ... trans_func(dst2, p)`，别名指针也算同一来源。
  - Rule 3（explicit type conversion）：`trans_func(dst1, (T1*)src)` 与 `trans_func(dst2, (T2*)src)` 任一源指针可能带类型转换。
  - Rule 4（element fetch + pointer fetch 组合）：如先 `get_user(len, ptr->len)` 再 `copy_from_user(msg, ptr, len)`——两次不是同一指针表达式，但覆盖语义相同的值。
  - Rule 5（loop involvement）：循环体里的两次 fetch 会被匹配成"上轮第二次 vs 下轮第一次"的跨迭代 double fetch → 应剔除（误报）。
- **工具架构**（论文工具仓库）：`text-filter/`（文本过滤法）、`cocci/`（coccinelle 匹配：testdir/、startcocci_linux.sh、startcocci_freebsd.sh、pattern_match_linux.cocci、pattern_match_freebsd.cocci、copy_files.py）、`auto_fix/`（基于 coccinelle 的自动修补）；`copy_files.py` 把可能有漏洞的源文件复制到 outcome 便于人工分析。
- **静态 vs 动态**：静态匹配能全量扫源码但误报多、需人工、只适用开源可解析源码、看不到编译优化导致的 double fetch；动态（bochspwn）已崩能写 PoC 但需 fuzzer 提覆盖率、适用闭源。后续 DEADLINE（S&P 2018）用 LLVM IR 符号执行检查 multi-read，减少误报。

## 触发条件

- 有 Linux/FreeBSD 内核源码（或其它可被 Coccinelle 解析的 C 代码），想系统找 double fetch 这类两段式取数 TOCTOU。
- 安装了 Coccinelle（apt-get install coccinelle）。
- 漏洞模式满足：两次从用户态取同一对象，第二次的数据被使用，且两次之间无锁/无复查。

## 利用步骤

1. `apt-get install coccinelle`；把待扫源码放进 `cocci/testdir`（或用 startcocci_linux.sh / startcocci_freebsd.sh 内置流程）。
2. 规则文件 pattern_match_linux.cocci 定义 `trans_func` = get_user/__get_user/copy_from_user/__copy_from_user，先跑 Rule 0 抓"同地址两次取数"，再叠加 Rule 1-5 精化。
3. 运行 `startcocci_linux.sh`（会清上次结果并调用 coccinelle 脚本）→ 结果在 `result.txt`；候选文件由 `copy_files.py` 拷到 `outcome/`。
4. 人工复核 outcome 里的候选：按 3 类模式（type selection / size checking / shallow copy）读代码，确认"第二次的数据被使用 + 两次之间用户可改"，再决定是否可成洞（论文得 6 个新 double fetch）。可结合 auto_fix 的 coccinelle 修补规则做修复验证。

## PoC

```c
/* 示意：Rule 0/规则集合要匹配的形态（非原文逐字 cocci 语法） */
trans_func(dst1, src, ...);        // 第一次取数
/* ... 期间 src 未被修改（Rule 1）/ 或 p = src（Rule 2）/ 或 (T*)src（Rule 3） */
trans_func(dst2, src, ...);        // 对同一地址第二次取数 → double fetch 候选
```

```
# 使用流程（论文工具仓库 cocci/）
apt-get install coccinelle
# 源码放 testdir/ 后：
bash startcocci_linux.sh         # 调 pattern_match_linux.cocci，日志写 result.txt
# 复核 outcome/ 下 copy_files.py 拷出的候选源文件
```

## 变体与关联

- **工具延伸**：DEADLINE（LLVM IR 符号执行 multi-read 检查）；`case study: Searching for a vulnerability pattern in the Linux kernel`（先用 syzkaller 发现 copy_from_user 源/目的写反 bug，再用 Semmle QL / coccinelle 搜同模式找到两个类似漏洞）——同一"IOC + 静态模式搜全仓"思路。
- **动态 counterpart**：bochspwn（Bochs 插桩乱序 double fetch 挖掘）、syzkaller 等；动态已崩可复现，静态全量但误报。
- **Win 方向**：作者猜想 IDA 加载符号 F5 反编译的 Windows 内核代码也有 double fetch 模式可静态匹配（未验证）。
- 关联 utilization：内核 double fetch 利用卡（如用户指针竞争改校验值/读值）。

## 检测与防御

- 代码侧避免 double fetch（论文建议）：第二次 fetch 只拷消息头之后的部分（**不要拷贝两次消息头**）；两次 fetch 只用同一份数据；用第一次的 header 覆盖第二次 header；比较两次数据不一致就中止；用锁/临界区让两次取数原子化（有性能代价）。
- 检测侧：把 `trans_func` 两段式取数做成 CI 静态规则（coccinelle/CodeQL），对新提交扫一遍；注意 Rule 1-5 的精化与循环误报过滤。
- 审阅静态结果时优先看 size checking 与 shallow copy 模式（第二次值是后续使用的关键数据）。
