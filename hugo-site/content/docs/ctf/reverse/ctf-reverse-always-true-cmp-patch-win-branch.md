---
id: ctf-reverse-always-true-cmp-patch-win-branch
title: 恒值局部变量比较导致永远走 lose 分支：IDA 把 cmp 立即数 patch 成与当前值一致，使 jnz 落空进入 win 打印 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: always-true-cmp-immediate-patch-win-branch
tags:
- ctf
- reverse
- patching
- ida
- cmp
- branch
cve: []
severity: info
confidence: low
status: verified
created: '2026-12-16'
updated: '2026-12-17'
verification:
  verified_by: V1336
  verified_at: '2026-12-17T00:02:39+08:00'
  notes: 已对照原文全文核对：打开即结束、mov [ebp+var_10],1 后 cmp byte ptr [ebp+var_10],imm8 配 jnz lose、把 0x540 处 cmp 立即数 patch 成与 1 比较使 jnz 落空进入 win 输出 flag 均与原文一致；无比赛名/题目名/来源 URL；无版本信息；dedup 复核候选 verdict=new 非同链。
url: /docs/ctf/reverse/ctf-reverse-always-true-cmp-patch-win-branch/
draft: false
kb_aliases:
- 恒真条件 patch
- cmp 立即数 patch
- 改比较值进 win 分支
- jnz 落空进 win
- 启动即退出的分支 patch
---

## 一句话结论

样本启动后直接结束：反汇编可见 win/lose 分支前对一个刚被赋值 1 的局部变量做 `cmp`/`jnz lose`（原立即数使跳转恒成立，永远走 lose）。在 IDA 里把该 `cmp` 的立即数 patch 成与变量当前值一致（样本 0x540 处改为与 1 比较），`jnz` 不再跳转，顺序落入 win 分支直接输出 flag。

## 原理

- 分支前置代码 `mov [ebp+var_10], 1; cmp byte ptr [ebp+var_10], imm8; jnz lose; ...; jmp win` 中，被比较的变量在同一基本块刚被写成常量，比较结果在编译期已确定。
- 若 `imm8` 与该常量不等（如与 0 比较而变量已为 1），`jnz` 恒成立，程序永远跳去 lose 并退出——这就是“打开即结束”的原因；把 `imm8` patch 为同值后 `jnz` 恒不成立，执行落到下一句（win 路径）。
- 等价 patch：把 `jnz` 改成 `jmp win`、改成 NOP、或反转条件；选择哪种看哪条路径能到目标输出。
- 这是纯本地静态 patch：改的是磁盘文件中的比较立即数/条件码，不依赖运行时数据。

## 触发条件

- 程序启动即退出/绕过主要逻辑，反汇编中能看到 win/lose 二分支且分支条件由恒值局部变量决定。
- 分支目标（win）路径中确实有输出/flag 逻辑；二进制可写（无签名校验/自校验）。
- 可用 IDA 反汇编与 patch 程序（或任意 hex 编辑器定位对应文件偏移）。

## 利用步骤

1. 在 IDA 从入口/`main` 往下看启动即返回的路径，定位同时存在 win 与 lose 目标的比较与条件跳转（样本 `0x540` 处的 `cmp`、`0x544` 的 `jnz`）。
2. 往上确认被比较变量的赋值（如 `mov [ebp+var_10], 1`），算出能让 `jnz` 不跳转的立即数。
3. 在 IDA 反汇编窗口选中 `cmp` 指令，Edit → Patch program → Assemble（或直接改指令字节）把立即数改为一致的值。
4. 把修改应用到输入文件（Edit → Patch program → Apply patches to input file），运行验证是否进入 win 并输出 flag。
5. 若改 cmp 后仍无输出，改 patch `jnz` 为 `jmp` 到 win 目标，或检查前面是否还有其它全局失败分支。

## PoC

无 PoC 脚本（IDA 手动 patch 步骤见上：改 `cmp` 立即数或 `jnz` 条件码后应用到文件）。

## 变体与关联

- 变体：条件由 `test`/`xor`+`jz` 构成时，直接改条件跳转字节（74↔75）或 NOP 掉。
- 变体：fail 路径是 `exit(1)` 而 win 路径在别处时，可把 `call exit` patch 成 NOP 看后续行为。
- 关联：[[ctf-reverse-cccha-flower-patch-chacha20]]（IDA/运行期改指令绕过校验）。
- 关联：[[ctf-reverse-divzero-seh-tea-rand-sum-key-patch]]（patch 改变执行流拿 flag 的同类思路）。
- 边界：程序有自校验/签名或反调试时，改磁盘文件可能被检测；可改用调试器在内存中改指令/寄存器。

## 检测与防御

- 对分析方：遇到“一运行就结束”的样本，先找 win/lose 分支和恒值比较，patch 比较立即数通常是最短路径。
- 对防护方（出题/反分析）：避免把赢/输分支写成单条恒值比较就能翻转；加入完整性自校验、反调试或把输出逻辑放到真正通过算法校验之后。
- 检测特征：启动即退出的样本中出现 `mov [局部], imm; cmp [局部], imm; jcc lose` 的固定序列，且存在未被走过的 win 基本块。
