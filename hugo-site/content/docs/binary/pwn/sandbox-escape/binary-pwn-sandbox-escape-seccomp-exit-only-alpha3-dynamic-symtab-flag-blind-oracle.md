---
id: binary-pwn-sandbox-escape-seccomp-exit-only-alpha3-dynamic-symtab-flag-blind-oracle
title: seccomp 仅放行 exit/exit_group 且限字母数字：alpha3 编码 shellcode 倒搜 _DYNAMIC/DT_SYMTAB 调 flag 函数，按字节比较「死循环 vs exit」超时盲注外带
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: seccomp-exit-only-alpha3-dynamic-symtab-flag-blind-oracle
tags:
- binary
- pwn
- shellcode
- seccomp
- alpha3
- side-channel
- dynamic-linker
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1399
  verified_at: '2026-12-20T01:05:20+08:00'
  notes: 已对照原文 pwn 段与图23核对：seccomp 仅放行 exit/exit_group、输入限字母数字用 alpha3、无 PIE 取 [0x602030]-0x6f690 得 libc base、倒搜 0x6FFFFEF5 定 _DYNAMIC 取 DT_STRTAB/DT_SYMTAB、搜 flag_yes_ 字符串→Elf64_Sym.st_value 加基址修正后 call、比较桩（相等死循环/不等 exit(60)）与 3s 超时 >2s 盲注、已知前缀 {dyn_15_4w 从下标 14 起枚举并与图23 结果一致；卡内已注明原文 add al,idx 按语义应为 add rax,idx；未复跑。
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-seccomp-exit-only-alpha3-dynamic-symtab-flag-blind-oracle/
draft: false
kb_aliases:
- seccomp 只允许 exit
- exit_group 侧信道盲注
- alpha3 字母数字 shellcode
- 倒搜 _DYNAMIC DT_SYMTAB
- shellcode 动态符号表找符号
- 超时盲注 退出死循环
- 逐字节比较盲注 flag
---

## 一句话结论

seccomp 只放行 `exit`/`exit_group`、输入只许字母数字、程序无 PIE 的 pwn 题：用 alpha3 把 shellcode 编成字母数字过字节限制；shellcode 从程序里保存的 libc 指针减固定偏移得 libc base，在内存中倒序搜 `_DYNAMIC`（按 `DT_GNU_HASH` 标签 0x6FFFFEF5 定位动态段），读 `DT_STRTAB`/`DT_SYMTAB` 找到同进程已加载的 `libflag.so` 里名为 `flag_yes_*` 的符号并 `call` 其函数；返回值无法输出，于是追加「取返回指针处字节与猜测字符比较：相等就跳进死循环保持连接，不等就 `exit(60)` 关连接」，远端用连接是否存活 ≥2s 的超时 oracle 逐字节盲注出 flag。

## 原理

- **沙箱限制**：seccomp 只允许 `exit`(60)/`exit_group`(231) 两个 syscall，输入又限字母数字——既不能 open/read/write，也不能直接 execve。于是把「猜没猜对」编码成「进程退不退出」的 1-bit 信道。
- **alpha3 过字母数字**：用 alpha3（x64 ascii mixedcase RAX 模式）把任意 x64 shellcode 编码成只含字母数字的等价指令流；发 `'42'` + 编码后的 payload 给程序。
- **定位 libc 基址**：程序没开 PIE，其数据段里存着 libc 指针（原文取 `[0x602030]`）；`sub rdi, 0x6f690`（该指针在 libc 内的已知偏移）即得 libc base。
- **倒搜 libflag.so 的 _DYNAMIC**：flag 函数在另一个已加载的共享库 `libflag.so` 中。内存布局上它在 libc 之下，从 libc base 向前逐字节用 `repe cmpsb` 比对 4 字节 `0x6FFFFEF5`（`DT_GNU_HASH` tag）定位到该库的 `_DYNAMIC` 表项；再读相邻表项拿到 `DT_STRTAB`（动态字符串表）与 `DT_SYMTAB`（动态符号表），并按 `_DYNAMIC` 地址换算出加载基址修正量。
- **在动态符号表里找 flag 函数**：在 `DT_STRTAB` 里搜 `"flag_yes_"`（`pushstr` + 8 字节比较）得到字符串偏移；遍历 `DT_SYMTAB`（Elf64_Sym 数组，st_name 在偏移 0）找 st_name 指向该字符串的符号，取 `st_value` 加基址修正 → 函数地址，`call rdi`（返回值即 flag 字符串指针，在 `rax`）。
- **逐字节盲注（等 / 不等）**：生成器在 payload 后按待测下标与猜测字符拼一段比较桩：`mov bl,[rax]`（读返回字符串当前字节）与猜测值 `add cl, guess` 后 `cmp rbx,rcx; jz done`；相等就跳过 `exit` 落进 `asm(sc.infloop())` 死循环（连接保持打开），不等则 `xor rax,rax; add al,60; syscall` = `exit(60)`（连接立即关闭）。
  - 原文生成器此处写的是 `add al, idx`，用来把返回值移到第 idx 个字符——按语义应为 `add rax, idx`（对 64 位指针加下标）。
- **远端判定**：`brute(idx, c)` 把 `'42' + ALPHA3.py 编码后的 alapayload` 发出，收 prompt 后 `start=time.time(); p.can_recv_raw(timeout=3); p.close(); end=time.time(); return end-start>2`——3 秒内连接没被关闭（超时 >2s）即猜中；很快 EOF 即未中。字符集 `{}_a-zA-Z0-9+!@#$%^&*()`，已知前缀 `{dyn_15_4w`，从下标 14 起逐位跑。
- **为什么绕这一大圈**：写类 syscall 全被 seccomp 禁掉，退出与否是唯一可观测输出；输入限字母数字，所以必须 alpha3 负载壳 + shellcode 自解析真实动态符号表。

## 触发条件

- seccomp 白名单只留 exit/exit_group（或极少数无输出 syscall），无法 write/read；
- 输入字符集受限（字母数字），需要 alpha3 等可见字符编码承载 shellcode；
- 无 PIE / 内存里可得 libc 指针，可据此定位已加载库的动态段；
- flag 由同一进程里另一个已加载共享库导出函数返回（动态符号可见），该函数可被直接调用；
- 可逐字节重放（每次连接独立、状态确定），并能观测「退出 vs 挂起」的时间差。

## 利用步骤

1. 确认 seccomp 规则（只允许 exit/exit_group）与输入字符集（字母数字）；确认无 PIE 与可用 libc 指针。
2. 写位置无关 shellcode：取 libc 指针减偏移 = libc base → 倒搜 0x6FFFFEF5 找到 libflag.so `_DYNAMIC` → 取 DT_STRTAB/DT_SYMTAB → 搜 `flag_yes_` 字符串 → 遍历 Elf64_Sym 取 st_value 加基址修正 → `call rdi`。
3. 生成器追加比较桩：`rax += idx`、`mov bl,[rax]`、`add cl, guess`、`cmp rbx,rcx; jz done`、`exit(60)`、`done: infloop`。
4. `python ./alpha3/ALPHA3.py x64 ascii mixedcase RAX --input=alapayload` 得字母数字 payload，`'42' + payload` 发出。
5. 收 prompt 后计时 `can_recv_raw(timeout=3)`：用时 >2 秒（连接被死循环吊住）= 猜中，否则换字符；`for q in range(14,100)` 跑完得 flag。

## PoC

```python
# 关键片段（基于原文 payload 生成器）
# 1) shellcode 主体：libc base → 倒搜 _DYNAMIC(DT_GNU_HASH=0x6FFFFEF5) → DT_STRTAB/DT_SYMTAB → "flag_yes_" → Elf64_Sym.st_value → call rdi
# 2) 比较桩（拼在 payload 末尾）
asm('''
    add rax, %d          # 返回指针 + 当前下标（原文写作 add al,%d）
    xor rbx, rbx
    xor rcx, rcx
    mov bl, [rax]        # 读 flag 当前字节
    add cl, %d           # 猜测字符
    cmp rbx, rcx
    jz done              # 相等 → 死循环，连接保持
    xor rax, rax
    add al, 60
    syscall              # 不等 → exit(60)，连接关闭
done:
''' % (idx, idx, guess) + asm(sc.infloop()))

# 3) alpha3 编码 + 超时判定
a = os.popen('python ./alpha3/ALPHA3.py x64 ascii mixedcase RAX --input="alapayload"')
se(b'42' + a.read())
ru(b'can you tell me how to find it??')
start = time.time(); p.can_recv_raw(timeout=3); p.close(); end = time.time()
hit = (end - start) > 2          # 连接被吊住 3s → 猜中
```

## 变体与关联

- alpha3 / 可见字符 shellcode：[[binary-pwn-sandbox-escape-alpha3-visible-shellcode-seccomp-orw]]（同编码器，ORW 场景）。
- exit 状态类侧信道：[[binary-pwn-sandbox-escape-chroot-openat-fd-exit-status-sidechannel]]（用 exit 状态码逐字节泄漏）、[[binary-pwn-rop-strcmp-rax-syscall-read-block-side-channel]]。
- 动态符号表手工解析：ret2dlresolve 系列（如 [[binary-pwn-stack-ret2dlresolve-partial-relro-64-fake-linkmap]]）是 ROP 伪造假链；本卡是 shellcode 直接遍历真实 `_DYNAMIC`/`DT_SYMTAB` 找已加载库的导出函数。
- 边界：有 write 类 syscall 可用时直接输出即可；flag 函数不在 `DT_SYMTAB` 导出（static/hidden）时搜不到；倒搜用标签比较不受整体 ASLR 影响但需确认 libflag.so 在 libc 之前；以「退出 vs 死循环」时间差做 oracle，网络抖动大时需加重试/调超时。

## 检测与防御

- 检测：沙箱若只剩 exit/exit_group，「是否退出/耗时」本身就是侧信道——统计 exit 时机可发现逐字节暴力；把隐藏 flag 函数加载进被测进程仍可被符号表遍历调用。
- 防御：seccomp 不能只靠禁 write 防护——flag 库不要以可解析动态符号导出（静态链接/剥离/hidden），敏感函数不要放进被测进程地址空间；限制连接重试次数；评测端对挂起连接做统一超时、忽略退出差异；真机沙箱把 secret 放进程外。
