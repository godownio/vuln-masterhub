---
id: binary-pwn-libc-strncmp-got-printf-env-leak
title: libc GOT 信息泄露：getenv/putenv 内部依赖 strncmp，把 strncmp.got 改成 printf 打印环境变量/flag
type: scenario
domain: binary
path: binary/pwn
technique: libc-strncmp-got-printf-putenv-env-leak
tags:
- binary
- pwn
- got
- libc
- strncmp
- printf
- putenv
- getenv
- info-leak
- arbitrary-write
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1125
  verified_at: '2026-12-13T06:49:30+08:00'
  notes: 已对照原文与12张图片核对；文中 babyheap 源码 putenv 分支与人机交互、exp 中 strncmp_got=libc+0x21A018+0x8*32 改写为 printf 后再 sec(2) 触发 putenv 与卡内一致；flag 在环境变量与文件两种情形卡内已做边界说明；未在本机复跑
url: /docs/binary/pwn/binary-pwn-libc-strncmp-got-printf-env-leak/
draft: false
kb_aliases:
- strncmp.got 改 printf
- putenv/getenv strncmp
- 环境变量泄露 flag
- libc GOT 信息泄露
- babyheap strncmp
---

## 一句话结论

glibc 的 `getenv`/`putenv`/`setenv` 在查找或替换环境变量时内部用 `strncmp` 比较环境字符串；在 libc `.got.plt` 可写的前提下，把 `strncmp` 的 GOT 槽改成 `printf`，再触发一次 `putenv`/`getenv`，环境比较就会变成 `printf` 输出环境条目，从而把环境变量中的 flag/敏感值直接打印出来——不需要 ROP，也不需要格式化字符串漏洞。

## 原理

- **环境变量查找依赖 strncmp**：glibc 的 `getenv(name)` 遍历 `environ`，用 `strncmp(name, entry, len)` 或等价比较判断变量名是否匹配；`putenv("NAME=value")` 在替换/插入条目时也会比较已有环境字符串。这些内部调用经过 libc 自己的 PLT/GOT 槽。
- **libc GOT 可写**：libc 若为 Partial RELRO（如样例 glibc 2.35），其 `.got.plt` 页可写；主程序 Full RELRO 不影响 libc。
- **替换成 printf**：用任意写把目标 libc 的 `strncmp` GOT 槽（示例 2.35 在 `.got.plt` 后段，按版本定位）覆盖为 `printf`。下一次 `putenv`/`getenv` 遍历环境时，原 `strncmp(s1, s2, n)` 变成 `printf(s1, s2, n)`；`printf` 把环境字符串当作格式串/参数输出，环境变量（如 `FLAG=flag{...}`）就出现在 stdout。
- **为什么比改 strlen 更直接**：`strncmp` 的比较对象正是环境条目本身，改 printf 后无需控制参数寄存器或找 one_gadget；只要环境里有 flag，触发一次环境操作即可泄露。
- **代价与边界**：若环境字符串包含 `%`，printf 会按格式解析，可能乱码/崩溃；若目标 libc 使用 SIMD/IFUNC 版本的 strncmp（`__strncmp_avx2` 等），需要覆盖实际被调用的那个 GOT 槽；libc Full RELRO/`-z now` 时槽只读，攻击不成立。

## 触发条件

- 已获得 libc 基址与一次可写到 libc `.got.plt` 的任意写（如堆 UAF + 任意地址写；本例 babyheap）。
- 目标 libc 的 `strncmp` GOT 槽可写，且 `getenv`/`putenv`/`setenv` 确实走该槽（版本/构建相关，需确认）。
- 环境变量中存在目标敏感值（flag 常被容器/启动脚本写入环境），且程序会调用环境操作（如 `putenv` 或 `getenv`）。
- stdout 可观察（回显或可写文件）。

## 利用步骤

1. 泄漏 libc 基址，确定目标 libc 中 `strncmp` 的 GOT 槽偏移（gdb 在 libc `.got.plt` 段查看槽指向 `strncmp_avx2` 等符号，或按版本查偏移）。
2. 用任意写把该槽覆盖为 `libc.sym["printf"]`。
3. 触发程序调用 `putenv`/`getenv`/`setenv`（示例中菜单项 5 的 `putenv("USER=flag?")`）；环境遍历时 `printf` 输出环境条目。
4. 观察响应/输出中的 flag；若输出截断或格式串报错，改用 `puts` 或调整触发的环境变量名。
5. 若第一次未命中，检查是否覆盖了实际调用的 SIMD strncmp 槽，或改用 `__strcasecmp` 等其它比较函数的 GOT 槽。

## PoC

```python
from pwn import *
context(arch="amd64", os="linux")
libc = ELF("./libc-2.35.so")
io = process(["./ld-linux-x86-64.so.2", "./pwn"], env={"LD_PRELOAD": "./libc-2.35.so"})

# 假设已通过 show/UAF 泄漏 libc base
libc.address = leaked - libc.sym["some_symbol"]

# 目标 libc 的 strncmp GOT 槽（按版本核对；示例偏移仅供定位参考）
strncmp_got = libc.address + 0x21A018 + 0x8 * 32
write_primitive(strncmp_got, p64(libc.sym["printf"]))

# 触发 putenv/getenv，内部 strncmp -> printf 打印环境变量
trigger_env_operation()   # 例如菜单 5 -> putenv("USER=flag?")
io.interactive()
```

## 变体与关联

- **libc GOT 槽改 one_gadget**：`strlen`/`memcpy` 等槽改成 one_gadget 直接 RCE，见 [[binary-pwn-libc-got-plt-hijack-full-relro-bypass]]。
- **plt0 + setcontext 链**：同一次任意写批量改 GOT 槽并伪造 ucontext，见 [[binary-pwn-libc-got-plt0-setcontext-ucontext-rce]]。
- **主程序 GOT/格式化字符串**：主程序未 Full RELRO 时的 GOT 劫持，见 [[binary-pwn-format-string-got-hijack]]。
- **heap 任意写来源**：本例通过堆 UAF + show 泄漏 + 受限任意写实现，见 babyheap 类题型的堆布局卡。
- **边界**：环境字符串的 `%`、SIMD 版本槽位、libc RELRO 状态都会影响成败；若 flag 不在环境而在文件，改 printf 只能看到文件路径而非内容，需要换 read/open 类劫持。

## 检测与防御

- 检测：libc `.got.plt` 中 `strncmp`/`strlen` 等槽指向 `printf` 或其它非预期函数；程序在执行 `getenv`/`putenv` 时出现异常输出或崩溃。
- 防御：对 libc 启用 Full RELRO/`-z now`；消除任意写漏洞；不要把 flag 放入环境变量（应在读取后立即使用并清除）。
- 启用 FORTIFY/CFI 可提高利用成本，但不能替代内存安全修复。
