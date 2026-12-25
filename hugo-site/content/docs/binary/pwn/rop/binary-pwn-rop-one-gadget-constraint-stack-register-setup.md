---
id: binary-pwn-rop-one-gadget-constraint-stack-register-setup
title: one_gadget 约束不满足时的环境布置：p64(0) 填栈、leave 迁 BSS、借返回值清 rax、万能 gadget 调 rsp
type: scenario
domain: binary
path: binary/pwn/rop
technique: one-gadget-constraints-stack-register-setup
tags:
- pwn
- one-gadget
- constraints
- stack-pivot
- leave
- bss
- rax
- gadget
- ret2libc
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1254
  verified_at: '2026-12-14T14:34:30+08:00'
  notes: 已对照原文核对：四种约束布置（p64(0) 填栈、leave 迁 BSS、write 后 mov eax,0 满足 rax==NULL、pop6 gadget 调 rsp）与原文 exp1-exp4 及 one_gadget 偏移一致；未本机重放。
url: /docs/binary/pwn/rop/binary-pwn-rop-one-gadget-constraint-stack-register-setup/
draft: false
kb_aliases:
- one_gadget 通杀思路
- one_gadget constraints 布置
- 栈填充满足 rsp 约束
- leave 迁 BSS 打 one_gadget
- rax == NULL 清零
- 万能 gadget 调 rsp
---

## 一句话结论

one_gadget 因 constraints（`[rsp+X]==NULL` 或 `rax==NULL`）不满足而打不通时，可按可控面选择四种布置：① 溢出字节充足时在 one_gadget 后追加 `p64(0)` 填充栈；② 无 PIE 时把 saved rbp 改到 BSS 并 ret 到 `leave`，栈迁移后由后续 read 写入 one_gadget；③ 借 ret 前返回 0 的调用（如 `write` 后的 `mov eax,0`）让 `rax==NULL`；④ 用 `add rsp,8; pop rbx..r15; ret` 万能 gadget 精确抬高 rsp 后再跳 one_gadget。

## 原理

- **one_gadget 与 constraints**：one_gadget 是 libc 中直接 `execve("/bin/sh", rsp+X, environ)` 的地址；constraints 是入口处必须成立的内存/寄存器条件（如 `[rsp+0x30]==NULL`、`rax==NULL`）。不满足时 execve 的参数指针非法，进程崩溃或退出，表现为「地址对但拿不到 shell」。
- **栈填充**：`[rsp+X]==NULL` 只要求栈上固定偏移处为 0。栈溢出后返回地址以上的栈内容由 payload 决定，在 one_gadget 地址后追加足够的 `p64(0)`（原文用 `p64(0)*100`）即可满足；前提是溢出字节数足够（原文程序把超长输入截为 1024）。
- **leave 迁 BSS**：当溢出区不足以覆盖约束位置、或需要更多可控空间时，把 saved rbp 改成 BSS 地址、返回地址改成 `leave; ret` gadget。`leave` 执行 `mov rsp,rbp; pop rbp` 把栈迁到 BSS，程序后续的 `read(0, bss_buf, n)` 把 `p64(one)*2` 等写入 BSS，函数返回时直接落在 one_gadget 上。前提是二进制无 PIE 或已知 BSS 地址。
- **rax==NULL**：直接控制 rax 很难，但若返回前程序调用了返回 0 的函数（原文示例在 `call _write` 后紧跟 `mov eax, 0`，随后 `leave; ret`），rax 天然为 0，可直接用约束为 `rax==NULL` 的 one_gadget（如 0x45216）。
- **万能 gadget 调 rsp**：`add rsp,8; pop rbx; pop rbp; pop r12; pop r13; pop r14; pop r15; ret` 一次抬高 rsp 0x40 以上并弹掉 6 个寄存器，可把 `[rsp+0x50]==NULL` 一类约束位置「弹」到受控区域；pop 的个数和入口可按目标约束增减，代价是 payload 变长。
- **为什么这些方法能通杀**：constraints 只有栈与少数寄存器两类；栈侧可通过填充、迁移、调 rsp 主动构造，寄存器侧可借程序自身的清零/返回值行为凑出，剩下不满足时退回常规 ROP。

## 触发条件

- 存在栈溢出且能控制返回地址；已知 libc 基址与 one_gadget 偏移。
- 栈填充法：溢出长度足以覆盖 one_gadget 之后的约束偏移。
- 迁移法：二进制无 PIE（或可泄漏 BSS 地址），且迁移后仍有可控输入点（如后续 read）。
- 寄存器法：ret 前存在把目标寄存器清零的指令序列（如 `mov eax,0`）。
- 万能 gadget 法：二进制中存在 csu 式多 pop gadget，且溢出字节足够容纳。

## 利用步骤

1. 用 `one_gadget` 工具列出候选地址与 constraints，标记每个候选要求的 `[rsp+X]` 或寄存器。
2. 判断可控面：溢出长度、能否控制 rbp、ret 前寄存器状态、是否有后续 read/write。
3. 选方法构造 payload：
   - 栈约束且字节充足 → one_gadget 后追加 `p64(0)*N`；
   - 栈可控空间不足 → saved rbp 指向 BSS + `leave; ret`，第二次输入把 one_gadget 写到 BSS；
   - 约束为 rax==NULL → 选 ret 前有 `mov eax,0` 的路径；
   - 约束偏移在溢出区外 → 万能 gadget 调 rsp 后接 one_gadget。
4. 触发返回，验证 shell；仍失败则换候选 one_gadget 或退回 ROP。

## PoC

```text
# ① 栈填充（约束 [rsp+0x30]==NULL）
payload = b'A'*0x88 + p64(canary) + p64(0) + p64(one) + p64(0)*100

# ② leave 迁 BSS（无 PIE；第二次 read(0, bss, 20) 写入两个 one_gadget）
payload = b'A'*(136-8) + p64(bss_buf) + p64(leave_ret)
# 随后发送 p64(one)*2

# ③ rax==NULL（ret 前 call _write; mov eax,0）
payload = b'A'*136 + p64(one_rax_null)     # 如 libc 2.23 的 0x45216

# ④ 万能 gadget 调 rsp（约束 [rsp+0x50]==NULL）
payload = b'A'*136 + p64(pop6_gadget) + p64(0)*7 + p64(one_rsp50)
```

偏移与 one_gadget 地址对应原文 libc 2.23（0x45216/0x4526a/0xf02a4/0xf1147），换环境需重新确认；PoC 为原文 exp 的最小化改写，未在本机重放。

## 变体与关联

- 变体：堆题里 one_gadget 不好用时用 `__realloc_hook` 的 `realloc+N` 入口微调栈帧（pop/push 数量受限时的替代），见 [[binary-pwn-heap-glibc223-uaf-fastbin-dup-malloc-hook-realloc-onegadget]]、[[binary-pwn-heap-calloc-tcache-overlap-realloc-hook-onegadget]]。
- 关联：格式化字符串写 hook 后触发 one_gadget [[binary-pwn-format-string-malloc-hook-one-gadget]]；栈返回地址直接改 one_gadget [[binary-pwn-format-string-one-shot-stack-return-address-two-n-writes]]、[[binary-pwn-format-string-stack-leak-hhn-return-onegadget]]。
- 关联：调 rsp 类 gadget 的另一种用途（跳过含 NUL 的受限溢出区）[[binary-pwn-rop-rsp-adjust-gadget-skip-null-constrained-overflow-region]]。
- 边界：glibc 版本不同则 one_gadget 地址/约束不同；PIE 且无 BSS 泄漏时迁移法不可用；约束涉及 rcx 等难以构造的寄存器时只能退回 ROP。

## 检测与防御

- 检测：崩溃现场 RIP 落在 libc 的 execve 附近但参数非法（进程以 127/段错误退出）；栈上出现连续的 0 填充 + libc 地址；ret 前 `mov eax,0` 等清零序列被利用。
- 防御：从根上消除栈溢出与任意写；开启 PIE/Canary/Full RELRO 提高地址泄漏与写 GOT 的门槛；one_gadget 的存在是 libc 特性而非漏洞，不能作为安全边界，glibc 升级只能减少候选数量。
