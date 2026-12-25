---
id: ctf-reverse-x64dbg-input-hardware-breakpoint-check-return-patch
title: 无符号菜单程序绕过权限校验：x64dbg 在栈上输入串下硬件断点，顺 strlen→strcpy 追到校验函数并把返回值 1 改成 0
type: scenario
domain: ctf
path: ctf/reverse
technique: x64dbg-input-string-hardware-breakpoint-return-patch
tags:
- ctf
- reverse
- x64dbg
- hardware-breakpoint
- dynamic-analysis
- patch
- return-value
cve: []
severity: low
confidence: low
status: verified
created: '2026-12-16'
updated: '2026-12-17'
verification:
  verified_by: V1336
  verified_at: '2026-12-17T00:03:11+08:00'
  notes: 已对照原文全文与 7 张图核对：菜单 1 List Files/2 Print File Contents/3 Exit、选 3 提示无权限、x64dbg 栈上 '3\r\n' 硬件断点→strlen(3)→strcpy→check、返回值 EAX=1 改 0 后再次输入 3 打印 flag，均与原文及图 01-07 一致；无比赛名/题目名/来源 URL；无版本信息；dedup 复核同手法候选定位/触发条件不同，保留成立。
url: /docs/ctf/reverse/ctf-reverse-x64dbg-input-hardware-breakpoint-check-return-patch/
draft: false
kb_aliases:
- x64dbg 输入串硬件断点
- 栈上输入下硬件断点追校验
- 改 EAX 返回值绕过权限
- strlen strcpy 硬件断点跟踪
- 无符号程序定位 check 函数
---

## 一句话结论

菜单式文件读取程序在请求 flag 文件时提示无权限，IDA 里库函数太多难以静态定位；改用 x64dbg：输入一个短标志串（如 `3`）后暂停，在栈中找到 `"3\r\n"` 并对字符下硬件断点，依次命中 strlen（返回长度 3）→ strcpy（在新缓冲区再下硬件断点）→ 类似校验的函数；运行到返回看到 EAX=1（拒绝），把它改成 0 后删断点继续，再次触发同一流程即通过权限检查并打印 flag。

## 原理

- **硬件断点跟随数据流**：用户输入是后续字符串处理函数的源数据；在输入缓冲区地址上下硬件访问断点（调试寄存器实现，不修改代码字节），谁读这块内存就会停在那里，从而把 strlen → strcpy → 校验的调用链自然串起来，绕过对库函数的静态识别。
- **权限判定在返回值**：调用方在拿到 check 函数返回值后与 1、-1、0 比较，决定是否打印文件；把返回时的 EAX 从 1 改成 0 即让调用方认为“允许访问”。
- **暂停时机定位输入**：在等待输入后暂停，栈/内存中搜索刚输入的字符串，即可找到缓冲区地址；后续字符串函数会继续传递该指针（strcpy 把内容复制到新缓冲区），于是再把断点移到新缓冲。
- **可重复触发**：改完返回值后程序回到菜单，再次选同一个文件会让同一校验函数以已修改的路径/状态通过（样本中校验函数再次调用即返回 0），于是打印 flag。

## 触发条件

- 本地可运行并可用 x64dbg 调试的 Windows 程序（带交互菜单/输入），存在基于函数返回值的权限或口令校验。
- 输入从控制台读入栈/堆缓冲区，之后经过 strlen/strcpy/strcmp 等字符串函数，适合用输入的地址作为断点锚点。
- 没有强反调试/反硬件断点保护。

## 利用步骤

1. 运行程序观察流程：选“2. Print File Contents”，再输入 `3`（flag 文件），提示 `You do not have permission to view this file`；其他文件可读，说明存在校验分支。
2. 重启程序，先输入一个短串（如先输入 `2`，再在文件名提示处输入 `3`），在输入完成后暂停（x64dbg 点暂停），在栈/内存窗口搜索 `"3\r\n"`，定位输入缓冲区地址。
3. 选中该字符下硬件访问断点（Hardware, on access），继续运行（F9）。
4. 第一次命中的通常是 strlen（观察其返回输入长度 3）；继续运行到下一个字符串函数，如 strcpy；此时在复制目标的新缓冲区下硬件断点。
5. 继续运行命中校验函数；不要进入，直接运行到该函数返回（F8/执行到返回），观察 EAX=1。
6. 在返回后把 EAX 改为 0（右键修改寄存器或命令 `set eax=0`），删除所有断点，继续运行。
7. 回到菜单后再次选择 `2` 并输入 `3` 回车；此时校验通过，文件内容（flag）被打印。
8. 若后续调用仍走原函数并重新校验，可用同样方式再改返回值，或直接在函数开头 patch 成 `xor eax,eax; ret` / 改条件跳转。

## PoC

无 PoC 脚本（x64dbg 手动调试流程见上）。

## 变体与关联

- 变体：输入不是从栈而是从 stdin/ReadFile 读入堆时，可在输入 API 返回处下断点，再对返回缓冲区下硬件断点。
- 变体：校验返回值不是 1/0 而是枚举/指针时，观察调用方比较的值再决定改什么。
- 变体：也可在检查后直接改 ZF/JCC，或改掉调用方的比较指令立即数（静态 patch 到文件）。
- 关联：[[ctf-reverse-always-true-cmp-patch-win-branch]]（同类分支/比较 patch 思路）。
- 关联：[[ctf-reverse-language-server-binary-parent-check-patch-chained-encoding-decode]]（校验 patch 绕过后继续后续解码）。
- 边界：有反调试、硬件断点检测（DR 寄存器检查）、完整性校验或全内存扫描时，硬件断点和改寄存器可能被发现；需先过反调试。

## 检测与防御

- 对分析方：无符号程序里用“输入串地址 + 硬件断点”顺藤摸瓜定位校验，是比静态翻库函数快得多的路径；定位后改返回值或条件跳转。
- 对防护方（反分析）：检测调试寄存器/硬件断点、对校验函数做内联/剥离符号、把返回值和业务逻辑耦合（如返回加密令牌而非布尔值），可提高改返回值的难度。
- 检测特征：程序对同一输入串依次调用 strlen/strcpy/校验；校验返回后调用方仅比较 1/-1/0 决定权限。
