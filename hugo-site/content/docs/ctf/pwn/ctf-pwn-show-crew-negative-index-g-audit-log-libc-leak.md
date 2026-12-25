---
id: ctf-pwn-show-crew-negative-index-g-audit-log-libc-leak
title: 'show_crew 负索引兜底分支泄露 libc：index ≤ -3 走 else 分支 printf("handler: %p", g_audit_log)，leak − 0x80e10 得 libc 基址'
type: scenario
domain: ctf
path: ctf/pwn
technique: show-crew-negative-index-else-branch-handler-printf-libc-leak
tags:
- ctf
- pwn
- libc-leak
- negative-index
- printf-pointer
cve: []
severity: low
confidence: high
status: draft
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/ctf/pwn/ctf-pwn-show-crew-negative-index-g-audit-log-libc-leak/
draft: false
kb_aliases:
- 负索引泄露 g_audit_log
- show_crew index -3
- 'handler: %p 泄露'
- 负索引 else 分支泄露
---

## 一句话结论

`show_crew(index)` 只按 `index == -1`、`index >= -1`、`index == -2` 分支，**负数没有下界检查**：`index <= -3` 会落到 else 兜底分支 `printf("handler: %p\n", g_audit_log)`，把全局函数指针 `g_audit_log`（指向 libc 的地址，偏移 0x80e10）打印出来；libc 基址 = leak − 0x80e10，再 `libc_base + libc.sym['system']` 得到 system。

## 原理

- 分支结构：`if (index == -2) return;` → `if (index == -1) { 列 8 个槽 + captain }` → `else if (index >= -1) { rec = (index == 8 ? &g_captain : g_crew[index]); if (rec) { g_last_viewed = rec; printf name/note/handler } else puts("empty") }` → `else { printf("handler: %p\n", g_audit_log); }`。
- `read_slot_index()` 不限制负数，所以 `index = -3`（或更小）走 else 分支；`g_audit_log` 是审计日志用的全局函数指针，指向 libc 函数，`%p` 直接输出其地址。
- 为什么能用：libc 基址 = 泄露值 − 该函数在 libc 中的偏移（原文环境 glibc 2.35-0ubuntu3.15，偏移 0x80e10）；得到 libc 后即可算 `system`、`/bin/sh` 等。
- 同接口的 `index >= -1` 分支在 `rec != nullptr` 时会写 `g_last_viewed = rec` 并打印 `handler: %p`（`crew->handler`），那是给 UAF 链设置悬垂指针用的（见关联卡）。

## 触发条件

- 菜单 show 接口只判 `index == -2 / == -1 / >= -1`，负数无下界；输入函数接受负整数。
- 程序里存在被 `%p` 打印的全局函数指针（如 `g_audit_log`）。

## 利用步骤

1. 进入 show：`cmd(2)` → 提示 `index: ` → 发送 `-3`。
2. 读 `handler: ` 前缀，再读 14 个 hex 字符（`%p` 的 `0x7f...` 形式）。
3. `libc_base = int(hex, 16) − 0x80e10`；`system = libc_base + libc.sym['system']`。
4. 用于后续劫持（如覆盖 handler 为 system，见关联卡）。

## PoC

```python
cmd(2)                       # show crew
io.recvuntil(b"index: ")
io.sendline(b"-3")           # index <= -3 走 else 分支
io.recvuntil(b"handler: ")
leak = int(io.recv(14), 16)  # printf("handler: %p\n", g_audit_log)
libc_base = leak - 0x80e10
system = libc_base + libc.sym["system"]
```

## 变体与关联

- 变体：负索引落到数组前的隐藏槽位（见 [[ctf-pwn-negative-index-hidden-slot-encoded-fptr]]）；越界读下标、`index == 8` 的 captain 槽等。
- 关联：[[ctf-pwn-uaf-last-viewed-handler-action-template-reclaim-system]]（同题主链：UAF 重占 + handler 覆盖 → system）、[[ctf-pwn-negative-index-hidden-slot-encoded-fptr]]。
- 边界：偏移 0x80e10 依赖具体 libc 版本（原文 2.35-0ubuntu3.15），换版本需重新确认该符号偏移；若 `index == -2` 被提前 return，则用 `-3` 而不是 `-2`。

## 检测与防御

- 审计视角：对索引做完整范围检查（`index < 0 || index >= N` 直接拒绝），不要留 `else` 兜底分支输出内部指针。
- 现实防御：不要把函数指针/地址用 `%p` 输出给用户；ASLR 之外还要避免信息泄露（指针混淆、`%p` 输出脱敏）。
- 检测：日志中同一接口出现负数索引访问（如 -3）即告警。
