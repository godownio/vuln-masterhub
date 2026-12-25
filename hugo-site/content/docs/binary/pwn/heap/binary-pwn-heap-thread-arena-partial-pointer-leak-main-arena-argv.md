---
id: binary-pwn-heap-thread-arena-partial-pointer-leak-main-arena-argv
title: glibc 多线程堆的部分指针覆盖泄露：改数据指针末两字节指向 thread arena 的 main_arena 指针，environ 地址含 \x00 时改用 __libc_argv 泄露栈
type: scenario
domain: binary
path: binary/pwn/heap
technique: partial-pointer-overwrite-thread-arena-main-arena-argv-stack-leak
tags:
- pwn
- heap
- partial-overwrite
- thread-arena
- main-arena
- libc-leak
- stack-leak
- libc-argv
- glibc
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1107
  verified_at: '2026-12-13T03:00:14+08:00'
  notes: 已对照原文与图09-23核对：thread arena 地址-0x30 处字段(0x...08a0)存 main_arena 地址 0x7b999c819c80，数据指针末2字节覆盖为 \xa0\x08，strncpy 第三字节为\x00 故只需覆盖末尾2字节；图13 distance 0x7b999c819c80-0x7b999c600000=0x219c80 与 exp 减偏移一致；environ 低字节\x00 不可用（据此图19地址修正示例偏移为 libc+0x221200），改用 __libc_argv libc+0x21aa20 泄栈、stack=leak-0x118 与图21/22 rbp 0x7fffffffdc10 一致；strncpy 补零约束用目标-0x50 规避、分多次写 ROP 每次 sleep 与 exp 一致；libc2.35/CET 环境，未本机复跑
url: /docs/binary/pwn/heap/binary-pwn-heap-thread-arena-partial-pointer-leak-main-arena-argv/
draft: false
kb_aliases:
- thread arena 泄露 libc
- 部分覆盖指针指向 main_arena 指针
- environ 不能用以 __libc_argv 泄露栈
- 末两字节指针覆盖
- 多线程堆泄露
- non-main arena main_arena 指针
---

## 一句话结论

在已能对某个堆数据指针做“只改末 2 字节”的部分覆盖、且程序提供按指针打印内容的 `show` 时，多线程 glibc 目标有两条稳定的泄露路径：把数据指针末两字节改到非主线程 arena 结构里保存 `main_arena` 指针的字段（如 arena−0x30），`show` 即可读出 libc 地址（`libc = leak − main_arena 偏移`）；需要栈地址时，不要用 `environ`（其 libc 内地址低字节为 `\x00`，无法用 C 字符串形式的覆盖载荷表示），改用低字节非零的 `__libc_argv`（如 libc+0x21aa20），它保存着栈指针，`show` 后再减去固定偏移得到栈地址。

## 原理

- **部分覆盖的前提**：指针高字节在 ASLR 下不变，只覆盖低 2 字节即可在原地址 ±64KB 范围内重定向；配合 `show` 打印指针内容，可把“改指针”变成“任意读”。
- **libc 泄露源——thread arena**：glibc 多线程程序为非主线程分配 `non-main arena`；arena 结构中保存有指向 `main_arena` 的指针（文中位于 thread arena 地址 −0x30 附近）。数据块与 arena 结构同处一块线程映射，指针低 2 字节覆盖到该字段即可让 `show` 把 `main_arena` 地址当作字符串读出（6 字节），`libc_base = leak − main_arena 在 libc 中的偏移`（示例 libc 为 0x219c80）。
- **为什么能覆盖到**：原数据指针与目标字段位于同一 mmap 映射/相近地址，高 6 字节相同；只需在溢出载荷末尾写 2 字节（如 `\xa0\x08`）把偏移从 `0x...0b90` 改到 `0x...08a0`。第三字节为 `\x00` 不影响——它属于原指针保持不变的高位部分。
- **栈泄露源——__libc_argv**：常规做法是把指针改到 `environ`（libc 中的栈指针变量），但 `environ` 在 libc 内的地址低字节可能是 `\x00`（示例 libc+0x221200），而覆盖载荷经 `strcpy/strncpy` 处理是 C 字符串，无法在中间携带 `\x00`，因此“指针地址本身含 NUL”的目标不可用。
- **替代目标**：`__libc_argv`（示例 libc+0x21aa20）地址低字节 `0x20 0xaa` 均非零，其内容是 `argv` 数组指针（位于栈上），`show` 读出 6 字节即得栈地址；示例中 `stack = leak − 0x118`（偏移按 libc/启动方式校准）。
- **写回时的补零约束**：把改后的指针用于 `edit` 任意写时，`strncpy` 在源串不足 `n` 时会补 `\x00` 到 `n` 字节；若要写 libc 函数指针表等位置，把目标指针设为“目标−0x50”，先写 0x50 字节填充再写指针值，避免补零破坏目标前的结构。
- **偏移校准**：`main_arena` 偏移、`__libc_argv` 偏移随 libc 版本/是否加载调试符号变化，需用目标 libc 的符号/调试确认；栈偏移随启动环境变化，可多跑几次取稳定差。

## 触发条件

- 已有一个可控的堆/内存数据指针的部分覆盖原语（如 off-by-one/堆溢出只写末 2 字节），且程序 `show` 能打印该指针指向的内容。
- 目标为 glibc 多线程程序：存在 non-main arena，arena 结构中含 `main_arena` 指针。
- 已知目标 libc 版本（用于 main_arena、__libc_argv、system 等偏移）；ASLR 开启但高字节稳定。
- 覆盖载荷不能包含 `\x00`（C 字符串输入）：所选的中间目标地址低字节必须非零。
- 需要栈劫持时，目标环境可读 `__libc_argv` 指向的栈且存在可用的 pop rdi/system 等 gadget（CET/CFI 可能限制）。

## 利用步骤

1. 用调试器确认 thread arena 地址：pwndbg `arenas` 查看 main_arena 与 non-main arena；在 non-main arena 附近（如 arena−0x30/−0x20）找到保存 `main_arena` 地址的字段。
2. 构造部分覆盖：在溢出载荷末尾写目标字段低 2 字节（高 6 字节沿用原指针），使某数据块指针指向该字段；`show` 读出 6 字节，`libc_base = u64(leak) − main_arena_offset`。
3. 需要栈地址时，把数据指针末 2 字节改为 `__libc_argv` 地址低字节（确认非零），`show` 读出栈指针，`stack = leak − 固定偏移`（示例 0x118；每次写入前留出 `sleep` 让 show/写入按序完成）。
4. 用改后的指针做任意写：目标设为“目标地址 − 0x50”，payload = `填充 0x50 + 目标值`，规避 strncpy 补零；分多次写 ROP（每次写前等待，避免竞争下乱序）。
5. 打 libc 函数指针表/栈返回地址获取 shell；核对写入后的内存与寄存器（如 pop rdi、/bin/sh、system 依次落在栈上）。

## PoC

```python
# 1) libc 泄露：把数据指针末两字节指向 thread arena−0x30 的 main_arena 指针
new(b'a'*0x62)
edit(0, b'a'*0x60 + b'\xa0\x08')    # 覆盖后数据指针 -> arena 附近含 main_arena 指针的字段
free(0); new(b'a'*0x58); new(b'a'*0x58)
sleep(2); show(1)
libc_addr = h64() - 0x219c80        # main_arena 相对 libc 偏移，按版本校准

# 2) 栈泄露：environ 地址低字节为 \x00 不可用，改指向 __libc_argv
new(b'a'*0x68)
edit(2, b'b'*0x60 + p64(libc_addr + 0x21aa20))   # __libc_argv
free(2); new(b'a'*0x58); new(b'a'*0x58); sleep(2); show(3)
stack_addr = h64() - 0x118          # 栈偏移按环境校准

# 3) 任意写 + ROP：目标地址前移 0x50 规避 strncpy 补零
target = stack_addr + 8
new(b'a'*0x68); edit(4, b'b'*0x60 + p64(target)); free(4); new(b'a'*0x58); new(b'a'*0x58)
sleep(2); edit(5, p64(pop_rdi))     # 分多次写，每次写前等待
```

## 变体与关联

- **其他泄露源**：`_IO_2_1_stdout_`、`__free_hook`、GOT（PIE/Full RELRO 下受限）；environ 在地址低字节非零的 libc/加载基址下也可用，选择规则就是“目标地址低字节非零 + 内容是所需指针”。
- **非多线程目标**：主 arena 指针位于 libc 的 `main_arena` 符号附近，堆指针与 libc 不相邻时需先泄露堆或 libc 之一再二次利用；thread arena 路径依赖 non-main arena 与堆同映射。
- **部分覆盖写**：`binary-pwn-heap-house-of-blindless-link-map-dt-fini-low-byte`、`binary-pwn-stack-pie-partial-overwrite-low2-bytes-1-in-16-brute` 等卡覆盖其它场景的低字节覆盖；本卡补充“多线程堆泄露 main_arena/栈”的目标选择方法。
- **前置溢出**：本卡的指针覆盖原语常来自 `binary-pwn-heap-race-edit-stale-size-strncpy-overflow`（条件竞争旧尺寸溢出）；两者常串联。

## 检测与防御

- 缓解：glibc 2.32+ 对 tcache/fastbin 指针做 safe-linking，2.34+ 移除 hook；开启 CET（IBT/SHSTK）、CFI 可阻断部分 ROP/函数指针劫持。
- 隐藏指针：避免在可读结构（arena、堆块、全局表）中存放可直接利用的 libc/栈指针；编译时启用指针混淆/堆隔离（如 Scudo/Hardened malloc）。
- 程序层：`show` 输出限制长度并避免打印未初始化内存；对指针/索引做完整性校验。
- 审计/测试：对“部分覆盖指针 + show”组合做威胁建模；用 ASLR、多版本 libc 测试偏移稳定性，防止仅靠固定偏移的利用。
- 检测：进程内出现把堆指针改向 libc/arena 映射的异常读（越界 `%s` 打印）难以直接观测，主要靠加固与代码审计；可部署内存保护/CFI 方案提高利用门槛。
