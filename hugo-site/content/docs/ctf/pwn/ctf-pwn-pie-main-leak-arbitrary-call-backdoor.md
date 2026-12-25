---
id: ctf-pwn-pie-main-leak-arbitrary-call-backdoor
title: PIE 开启但程序打印 main 地址并直接调用用户输入地址：泄露地址 + 偏移计算跳转后门函数读 flag
type: scenario
domain: ctf
path: ctf/pwn
technique: pie-main-leak-arbitrary-call-backdoor
tags:
- ctf
- pwn
- pie
- aslr
- leak
- backdoor
- ret2win
- function-pointer
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1064
  verified_at: '2026-12-11T13:03:40+08:00'
  notes: 已对照原文与9图核对：图02 main打印main地址并将scanf输入地址当函数指针调用，图03后门redirect_to_success读flag.txt，图04实测main=0x55618c0e21a9跳0x55618c0e2262偏移0xB9得flag，均一致；无来源URL泄漏；CTF题无版本信息；未新增卡片
url: /docs/ctf/pwn/ctf-pwn-pie-main-leak-arbitrary-call-backdoor/
draft: false
kb_aliases:
- jumPIEng
- PIE 地址泄露绕过
- 打印 main 函数地址
- 任意地址跳转
- 输入地址直接 call
- 偏移计算跳后门
- ret2win 无溢出变体
---

## 一句话结论

题目开了 PIE，但 `main` 里 `printf("Main function address: %p\n", main)` 把自身运行时地址打印出来，随后 `scanf("%lx")` 读入一个地址并 `((void(*)(void))addr)()` 直接调用；用泄露的 main 地址加上"后门函数与 main 的静态偏移"就能算出后门（读取并打印 flag.txt 的 `redirect_to_success`）的绝对地址，输入该地址即完成跳转拿 flag——不需要任何内存破坏或 ROP。

## 原理

- **PIE 的核心被 `%p` 泄露破坏**：PIE 只随机化模块加载基址，模块内各函数相对偏移固定。打印 `main` 的函数指针等于直接泄露"基址 + main 偏移"，任何内部符号的运行时地址都可由静态偏移推出：`target = leaked_main + (target_static - main_static)`。
- **为什么能控制 PC**：`scanf("%lx", v4)` 把用户输入的十六进制数写入栈变量，之后 `((void(*)(void))v4[0])()` 把该值当函数指针调用。程序没有做地址范围校验，等于给了任意代码地址跳转原语；与缓冲区溢出相比，这里连栈布局都不需要计算。
- **后门函数**：反编译可见 `redirect_to_success()`（原文在 IDA 中直接发现）先 `puts` 一句错误提示，再 `fopen("flag.txt","r")`、`fgets`、`printf("Flag: %s\n", s)`，即目标程序自带读 flag 的 winner 函数。偏移可由 IDA 地址相减或用 `readelf`/`nm` 得到（原文示例 main 0x…21a9、后门 0x…2262，偏移 0xB9）。
- **地址格式**：`scanf("%lx")` 按十六进制解析，输入可带 `0x` 前缀亦可省略；32/64 位需注意 `%lx` 与指针宽度的匹配，64 位下高位地址必须完整输入。
- **边界**：跳转后若后门对栈对齐/返回地址有依赖，可能在部分环境崩溃，但读 flag 的副作用已发生；若目标没有后门函数，则需跳 `system("/bin/sh")` 类现有符号或转向 ROP。

## 触发条件

- 目标二进制开启 PIE 但以 `%p` 等形式泄露某个内部函数地址（此处为 main）；
- 程序存在"读入地址并调用"的逻辑（或可被诱导的间接调用）；
- 二进制中存在 winner/后门函数，或现有符号（`system`、`execve`）足以完成利用；
- 攻击者能向该输入点提交十六进制地址。

## 利用步骤

1. 运行/连接目标，记录打印出的 main 地址（或程序泄漏的任一函数地址）。
2. 在 IDA 中记录 main 与后门函数的静态地址，计算 `offset = backdoor - main`（含符号的情况可直接查符号偏移）。
3. 计算 `backdoor_runtime = leaked_main + offset`，按程序要求的格式（如 0x%lx）作为重定向地址输入。
4. 程序 `printf` 确认地址后调用该指针，后门执行读取 flag.txt 并输出。
5. 若一次不成功，检查是否要求地址对齐、是否需先满足前置分支、以及 ASLR 是否在重连后变化导致需重算。

## PoC

```python
# 交互要点：解析泄露的 main 地址，加上后门偏移后回填
from pwn import *
p = process('./jumPIEng')          # 或 remote(...)
line = p.recvuntil(b'address')     # "Main function address: 0x..."
leaked = int(re.search(rb'0x[0-9a-f]+', line).group(), 16)
backdoor = leaked + 0xB9           # IDA: redirect_to_success - main
p.recvuntil(b':')
p.sendline(hex(backdoor).encode())
p.interactive()
```

```text
# 原文实测：main=0x55618c0e21a9，输入 0x55618c0e2262，
# 程序输出 "Redirecting to address 0x55618c0e2262!" 后打印
# Flag: flag{...}
```

## 变体与关联

- 常规 ret2win 需要栈溢出覆盖返回地址；本卡是"程序自带任意调用 + 代码指针泄露"，省去偏移到返回地址的计算。
- 若泄露的是 `printf`/`puts` 等 libc 函数，则转为 libc 基址泄露（ret2libc 前置步骤）；若泄露的是栈地址，则可转向栈上 shellcode/返回地址覆盖。
- 类似弱点：把用户输入直接赋给函数指针、信号/SELinux 回调表、`qsort` 比较函数指针、解释器 dispatch 表等。
- 与"partial overwrite 绕过 PIE"互为替代：能泄露完整地址时直接用偏移计算最省事。

## 检测与防御

- 程序不应向用户输出函数指针/栈地址等运行时地址；调试接口与错误信息要过滤 `%p` 内容。
- 不应把外部输入直接当函数指针调用；如需回调，应使用固定白名单表并校验索引。
- 编译期可启用 `-fPIE -pie` 的同时避免地址泄露，配合 ASLR 才能让 PIE 真正生效。
- CTF 场景无防御；实际系统上可结合 CFI（控制流完整性）限制间接调用目标。
