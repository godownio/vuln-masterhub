---
id: binary-pwn-stack-ret2main-libc-start-call-main-call-rax-partial-overwrite
title: 重启 main（ret2main）：部分覆写 main 返回地址低字节到 __libc_start_call_main 的 call rax 前置 gadget 再执行 main
type: scenario
domain: binary
path: binary/pwn/stack
technique: ret2main-call-rax-partial-overwrite-restart-main
tags:
- pwn
- stack
- ret2main
- partial-overwrite
- libc
- rop
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1119
  verified_at: '2026-12-13T05:00:59+08:00'
  notes: 已通读原文并逐张核对 13/13 图片（04/07/09/10/12 读缩小版）：main 栈布局、checksec（含 SHSTK/IBT Enabled 仍利用）、libc 0x2407C 与 0x29D89 mov rax+call rax、GDB __libc_start_call_main+122 与栈上 main 指针、第三例两次 read/printf 均与卡内描述一致；三例 gadget 低字节 0x7c/0x89/0x04 与 one_gadget 0x45216 引用正确；CET 边界备注为对 checksec 截图的合理注解；无比赛名与泄漏字段。原文 exp 未由本验证运行
url: /docs/binary/pwn/stack/binary-pwn-stack-ret2main-libc-start-call-main-call-rax-partial-overwrite/
draft: false
kb_aliases:
- ret2main
- 重启 main
- 重启main函数
- __libc_start_call_main+122
- call rax 重启
- 返回地址低字节覆写
- magic gadget restart main
---

## 一句话结论

当程序只有一次读入、无法在一次交互内完成"泄露 + 利用"时，可以把 `main` 保存的返回地址（位于 `__libc_start_call_main` 中调用 main 的 `call rax` 之后、低字节固定）只覆写最低 1 个字节，使其指回同一 256 字节块内 `mov rax, [rsp+..]; call rax` 的指令；该栈槽仍保存着 main 指针，`call rax` 会再次调用 main（重启），程序因此获得又一轮 read/printf，可分阶段泄露 canary/libc/PIE 后再打 ROP。

## 原理

- **glibc 启动链**：`_start → __libc_start_main → __libc_start_call_main`，真正的 `main` 是由 `__libc_start_call_main` 中的 `call rax`（rax 提前装入 main 指针）调用的。因此 main 的返回地址就是该 `call rax` 的下一条指令（如 `__libc_start_call_main+122`），而 main 指针被保存在一个固定的栈槽里。
- **为什么只改 1 字节就够**：返回地址在 libc 内部，ASLR 只随机化高位，低 12 位页内偏移固定。把最低字节改成同一块内 `mov rax, [rsp+0x..]; call rax` 序列的偏移（如 libc-2.31 的 `0x2407C`、另一版本的 `0x29D89`），返回时即执行"重新读出 main 指针 → call rax"，main 再次运行。不需要先泄露 libc 基址。
- **前提是 call 后返回地址与 gadget 同块**：gadget 是 `call rax` 前面几条 reload main 的指令；返回地址低字节如 `0x83`/`0x92` 改成 `0x7C`/`0x89` 即可落在同一 256 字节页块内。若两者不在同一块或 main 不是经 `call rax` 调用，则此方法不成立。
- **再次进入 main 的效果**：main 栈帧重建，程序重新执行 `init`、`read`、`printf` 等逻辑，等价于"再来一次"，于是单次输入限制被打破；可重复多次直到拿齐 canary、PIE 基址、libc 版本。
- **与 canary 的配合**：有 canary 时，第一次溢出可先覆写 canary 最低的 `0x00` 字节使其变为可打印字符，利用 `printf("%s", buf)` 把 canary 带出（%s 一直打印到下个 NUL）；下一次再带正确 canary + 低字节覆写重启，之后才构造 ROP。
- **CET 备注**：样例的 checksec 显示 SHSTK/IBT Enabled 仍能成功，说明实际运行环境未强制 shadow stack；若目标真正启用 CET，改写返回地址会触发控制流保护，需要另寻路径。

## 触发条件

- 程序只有一次（或不足以完成泄露+利用的）输入/输出，而漏洞（栈溢出、格式化字符串等）能覆盖到 main 的返回地址。
- 能控制返回地址的最低字节，且高字节保持不变（部分覆写）。
- 能获得题目 libc 附件（或可用 libc 数据库匹配）以确定 `__libc_start_call_main` 中 `call rax` 及前置 `mov rax,[rsp+..]` 的偏移，确认两者同一 256 字节块。
- 有 canary 时需先泄露 canary（`printf("%s")` 低字节覆写、格式化字符串等）。
- 目标未强制 CET shadow stack。

## 利用步骤

1. checksec + 反编译确认保护、溢出偏移（缓冲区到 canary、canary 到返回地址）。
2. 在题目 libc 中反汇编 `__libc_start_call_main`/`__libc_start_main`：定位调用 main 的 `call rax`（返回地址为其下一条指令），以及其前面的 `mov rax, [rsp+...]` 指令；记录 gadget 偏移（如 `0x2407C`、`0x29D89`）和返回地址偏移，得出要写入的低字节（`gadget & 0xff`）。
3. 第一轮：发送 padding + [正确 canary] + padding + `p8(gadget_low)` 触发 main 返回，进入重启 gadget，main 再次执行。
4. 第二轮（或所需轮数）：利用新增的 read 写入 ROP 链（`pop rdi; /bin/sh; ret; system` 或 one_gadget），所需 libc/PIE 地址用此前 printf/`%s` 泄露的返回值计算。
5. 多次不足时可反复重启 main 继续泄露；调试时在 main 返回处下断点确认 `__libc_start_call_main+122` 与栈上 main 指针。
6. 拿 shell 后输出 flag。

## PoC

最小骨架（偏移、gadget 低字节按目标 libc 实测替换；`gadget_low` 为 libc 内 `mov rax,[rsp+..]; call rax` 指令偏移的最低字节）：

```python
from pwn import *
context(os='linux', arch='amd64')
p = process('./pwn')

# 第 1 轮：溢出到返回地址，仅改最低字节，重启 main
payload = b'A' * off_to_ret + p8(gadget_low)      # 有 canary 时先拼正确 canary
p.send(payload)

# 第 2 轮：新增的 read 里写 ROP
payload2 = b'A' * off_to_canary + p64(canary) + p64(rbp) \
         + p64(pop_rdi) + p64(binsh) + p64(ret) + p64(system)
p.sendline(payload2)
p.interactive()
```

```text
# 文中三例的 gadget/低字节（各自 libc 实测）
libc-2.31:  gadget = 0x2407C（返回地址 __libc_start_call_main 区 call rax 后，低字节 0x7c）
另一 libc:  gadget = 0x29D89（低字节 0x89）
第三例:     返回地址低字节改为 0x04，配合 canary 泄露与 one_gadget 0x45216
```

## 变体与关联

- 变体：libc 2.34+ 的 `__libc_start_call_main` 内部同样是 `call rax` 调 main，gadget 偏移不同但模式一致，需按附件 libc 重新定位。
- 变体：无输出函数时也可仅靠重启获得更多 read，实现多阶段写内存/构造 ROP。
- 变体：canary 泄露与重启组合——先覆写 canary 最低零字节让 `%s` 泄漏 canary，再带 canary 重启，解决"全保护 + 单次输入"。
- 关联：[[binary-pwn-format-string-single-shot-fini-array-restart-got-system-plt]]（fini_array 劫持实现"再来一次"）。
- 关联：[[ctf-pwn-got-write-granularity-exit-got-loop-ret2system]]（写 exit GOT 形成循环执行）。
- 边界：main 非经 `call rax` 调用（如静态链接、非 glibc、被拦截）不适用；真 CET shadow stack 会让返回地址覆写直接崩溃；部分覆写要求目标 gadget 与返回地址同 256 字节块。

## 检测与防御

- 防御：开启 canary + PIE + Full RELRO；若平台支持则启用 CET shadow stack，阻断返回地址篡改；限制单次 read 后直接返回的"一锤子"逻辑并无必要——关键是让泄露与利用无法叠加。
- 检测：返回地址低字节被改写跳入 libc 中部、同一进程内 main/init 被多次执行、异常 `call rax` 到达 main 的调用栈。
- 调试/验证：在 main 返回处断点观察返回地址（应为 `__libc_start_call_main+122`），栈上应有 main 指针；重启后再次断在同一位置即成功。
