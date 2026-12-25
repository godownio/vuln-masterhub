---
id: binary-pwn-format-string-stack-leak-hhn-return-onegadget
title: 菜单程序控制台输入直接作格式串：%p 一次泄 libc 与栈，第二轮 %hhn 逐字节把返回地址改成 one_gadget
type: scenario
domain: binary
path: binary/pwn/format-string
technique: stack-fmt-leak-libc-stack-hhn-return-onegadget
tags:
- pwn
- format-string
- stack
- libc-leak
- hhn
- one-gadget
- ret2libc
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1254
  verified_at: '2026-12-14T14:32:21+08:00'
  notes: 已对照原文核对：printf(&buf,&buf)、%p 泄漏 libc/栈、%hhn 升序改返回地址到 one_gadget 与原文脚本一致；未本机重放。
url: /docs/binary/pwn/format-string/binary-pwn-format-string-stack-leak-hhn-return-onegadget/
draft: false
kb_aliases:
- printf(&buf,&buf)
- 两阶段格式化字符串
- '%hhn 写返回地址'
- 菜单题格式串
- one_gadget 返回地址
- '%p 分隔符定位栈'
---

## 一句话结论

菜单程序的「控制台输入」功能把用户缓冲区直接交给 `printf(&buf, &buf)`，先用带分隔符的一串 `%p` 一次读出 libc 返回地址与栈地址（libc 基址 = 泄漏值 - 0x110081，栈地址直接可用），第二轮把目标返回地址追加在格式串末尾，用 `%<n>c%<idx>$hhn` 按升序逐字节把返回地址改成 libc one_gadget（0x4f2c5），函数返回即执行。

## 原理

- **格式串可控**：`read(0, &buf, 0x100); printf(&buf, &buf);` 中第一个参数是用户缓冲区，`%N$p` 可以按 64 位调用约定读取寄存器与栈上的参数。
- **一次泄漏两个地址**：原文用 `%p%p-%p-%p-%p-%p-%p%p%p%p%p*%p*` 这种带分隔符的格式串，在两个分隔符之间分别取到 libc 返回地址（减去固定偏移 0x110081 得 libc 基址）与栈地址；`ret_addr = stack + 0x8` 即保存返回地址的栈槽。
- **追加地址写**：64 位格式串不能把含 `\x00` 的目标地址放在前面（会被截断），要把地址 8 字节追加在格式串末尾，并做 16 字节对齐使地址落在参数槽上；`%hhn` 一次写 1 字节，按目标字节升序排列保证 `%c` 打印计数单调递增。
- **one_gadget 收尾**：把返回地址低 6 字节覆盖成 libc 中 one_gadget 的地址，函数返回时直接跳转执行，满足约束即拿 shell。
- **另一漏洞**：`login` 中 `malloc(size)`（size ≤ 0xFF）后 `read_n(token, 0x100)` 的堆溢出原文未使用，仅作为备选原语。

## 触发条件

- 程序存在 `printf(用户可控格式串)` 且格式串位于栈上（或可通过参数槽寻址），并提供多轮输入机会。
- 能泄漏 libc 地址与栈地址；目标 libc 版本已知（用于 one_gadget 偏移）。
- one_gadget 的约束（如 `[rsp+0x30]==NULL`）在返回点满足。

## 利用步骤

1. 创建/登录用户，进入菜单的「从控制台接收输入」（show）功能。
2. 第一轮发送带分隔符的 `%p` 串，解析出 libc 返回地址与栈地址，计算 libc 基址与 `ret_addr`。
3. 第二轮构造 `%hhn` 升序写入 payload：`fmtstr(8, ret_addr, p64(one_gadget)[:6], 0)`，末尾追加 `p64(ret_addr+cnt)`。
4. 发送 payload 后函数返回触发 one_gadget，再执行 `cat flag` 读 flag。

## PoC

```text
# 第一轮：泄漏
%p%p-%p-%p-%p-%p-%p%p%p%p%p*%p*
libc_base = int(泄漏的libc指针,16) - 0x110081
stack     = int(* 分隔的栈指针,16)
ret_addr  = stack + 0x8

# 第二轮：写返回地址（升序 %hhn，地址追加在格式串末尾）
payload = "%<delta>c%<idx>$hhn" ... (每字节 16 字节对齐) + p64(ret_addr), p64(ret_addr+1), ...
# 目标值：libc_base + 0x4f2c5（one_gadget）
```

原文脚本的 `fmtstr()` 即实现上述「地址后置 + 对齐 + 升序 %hhn」布局；未在本机重放。

## 变体与关联

- 变体：泄漏轮也可直接用 `%p` 扫栈定位 libc/栈，不依赖固定参数序号；写入可用 `%hn` 两字节粒度减少输入长度。
- 关联：一次性格式化字符串两次 `%n` 写返回地址 [[binary-pwn-format-string-one-shot-stack-return-address-two-n-writes]]（单次 printf，本卡为两阶段多轮）；64 位地址后置对齐升序写 [[binary-pwn-format-string-64bit-address-appended-align-ascending-write]]（本卡复用的布局技巧）；`%hhn` 改返回地址做循环/ROP 分阶段 [[binary-pwn-format-string-full-protect-hhn-reenter-rop-staging]]。
- 边界：格式串不在栈上且无法搭指针链；输入轮数不足；one_gadget 约束不满足（可改 ROP 链）。

## 检测与防御

- 检测：二进制中存在 `printf` 以非字面量为格式串的调用（`-Wformat-security` 可告警）；运行时输入中出现大量 `%p`、`%hhn`。
- 防御：一律 `printf("%s", buf)` 或 `write(1, buf, strlen(buf))`；编译开启 FORTIFY_SOURCE 与格式化字符串检查；开启 PIE/Full RELRO/Canary 增加利用难度。
