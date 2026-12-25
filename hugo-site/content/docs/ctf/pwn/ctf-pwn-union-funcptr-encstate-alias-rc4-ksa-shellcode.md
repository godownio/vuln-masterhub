---
id: ctf-pwn-union-funcptr-encstate-alias-rc4-ksa-shellcode
title: union 函数指针与加密状态指针共享内存：位掩码类型检查绕过 + 逆 RC4 KSA 在 S-box 缓冲区布置 shellcode
type: scenario
domain: ctf
path: ctf/pwn
technique: union-funcptr-state-alias-rc4-ksa-shellcode
tags:
- pwn
- union
- type-confusion
- function-pointer
- rc4
- shellcode
- bitmask-check
- rwx
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1206
  verified_at: '2026-12-14T02:39:15+08:00'
  notes: 已对照原文与4张截图核对：workspace_t union 中 print_encoded 与 enc_state 共享内存、位掩码 (3&2)==2 绕过、secure_malloc RWX、逆 KSA 构造 S-box shellcode、call rcx 两阶段读取均与图01-04一致。
url: /docs/ctf/pwn/ctf-pwn-union-funcptr-encstate-alias-rc4-ksa-shellcode/
draft: false
kb_aliases:
- union 函数指针别名
- 共享内存函数指针劫持
- 位掩码类型检查绕过
- 逆 KSA 构造 shellcode
- RC4 S-box 当 shellcode
---

## 一句话结论

当 C 程序把"函数指针"和"运行时分配的数据指针"放进同一个 union、并且类型校验用位掩码 `(type & T) == T` 而不是精确比较时，一个 `TYPE_ENCRYPT=3` 的对象能通过 `TYPE_ENCODE=2` 的检查，使 `print` 走 `ws->print_encoded(...)`——而该函数指针已被 `set_key` 中 `ws->enc_state = secure_malloc(...)` 的赋值覆盖成 RC4 S-box 缓冲区的地址；由于 S-box 位于 RWX 页且内容由用户 key 经 KSA 置换而成，逆向 KSA 让 S-box 字节等于一段 stage-1 shellcode，即可在 `print` 时直接跳入执行。

## 原理

- **union 别名**：结构体里 `union { void (*print_encoded)(const char *, size_t); char *enc_state; }` 两个成员共享同一 8 字节。程序以为 `enc_state` 只存加密状态指针，但写它同时就改写了函数指针；读函数指针就是在读状态指针。
- **位掩码校验缺陷**：`CHECK_TYPE(ws, t)` 定义为 `(ws->type & t) == t`。类型值 `TYPE_ENCRYPT=3` 的二进制是 `11`，对 `TYPE_ENCODE=2`（`10`）做与运算得 `10 == 2`，检查通过。于是"加密类型不允许编码/打印"的分支判断被绕过，`print_state` 里 `ws->print_encoded(ws->input_buf, ws->buf_len)` 被调用。
- **函数指针被数据指针覆盖**：`set_key` 执行 `ws->enc_state = secure_malloc(RC4_SZ)`，把 union 写成一个堆/映射区地址。`secure_malloc` 用 `mmap(..., PROT_READ|PROT_WRITE|PROT_EXEC, ...)` 分配并返回带保护页的 RWX 区域，因此该地址本身可执行。调用 `print_encoded` 即等价于 `call` 到这块缓冲区。
- **S-box 内容可控**：`set_key` 把 `enc_state` 初始化为 `0..255`，再用用户 key 做标准 RC4 KSA 置换。置换结果是 `0..255` 的一个排列——字节内容完全由 key 决定（但每个字节值只能出现一次）。把"期望的 S-box 数组"作为已知量逆推 KSA 每一步的 key 字节，就能让缓冲区前 N 字节精确等于一段小 shellcode。
- **两阶段 shellcode**：排列不允许重复字节，`/bin/sh` 这类含重复字符的串放不进去；stage-1 只做 `read(0, rcx, 0x400)`（`call` 时 `rcx` 恰好保存函数指针即缓冲区地址），读取 stage-2 完整 shellcode 覆盖自身页面后执行，绕开"无重复字节"限制。

## 触发条件

- C/C++ 程序中 union 同时容纳函数指针与数据指针，且程序流程先写数据指针、后经另一条路径调用函数指针；
- 类型/状态校验使用位掩码 AND 而非精确相等或枚举 switch，且存在"复合值"可通过低位检查（如 3 通过 2 的检查）；
- 数据指针指向的内存可执行（RWX mmap、JIT 缓冲区、未开 NX 等）；
- 攻击者可控制写入该内存的内容（本例为 RC4 key）。

## 利用步骤

1. 选择触发"写 enc_state"的类型（如 encrypted），调用 `set_key` 让 `enc_state = secure_malloc(...)`，函数指针随之变为 S-box 地址。
2. 构造目标 S-box：前 N 字节为 stage-1 shellcode（字节值互不重复），其余位置按序填入 0..255 中未用到的值，凑成完整排列。
3. 逆向 KSA：按 `j = (j + state[i] + key[i]) & 0xFF; swap(state[i], state[j])` 的正向流程，对目标数组逐步求逆，得到每个 key 字节；以十六进制提交 key，程序完成 KSA 后缓冲区内容即目标 S-box。
4. 选择可通过位掩码检查的类型值（如 encrypted=3），调用 `print`：`print_encoded` 被调用，`call rcx` 跳入 S-box 执行 stage-1。
5. stage-1 从 stdin 读入 stage-2 shellcode 覆盖当前页并跳转，get shell。

## PoC

核心逆向 KSA 片段（pwn 脚本，目标数组为 `target`）：

```python
state = list(range(256))
key = [0]*256
j = 0
for i in range(256):
    tg = target[i]
    target_idx = state.index(tg)
    key[i] = (target_idx + 0x300 - j - state[i]) & 0xff
    j = target_idx & 0xff
    state[i], state[j] = state[j], state[i]
```

其中 `target = list(stage1_bytes) + [c for c in range(256) if c not in stage1_bytes]`；stage-1 示例：

```asm
xor edi, edi
mov rsi, rcx
mov dh, 0x4
syscall        ; read(0, rcx, 0x400)
```

之后 `print` 触发 `call rcx`（gdb 中断在 `call rcx` 可见 rcx 指向 S-box 页），发送 `nop` 填充 + `execve("/bin/sh")` 的 stage-2 即可。无独立可复现二进制，PoC 为原文 exp 的机制归纳。

## 变体与关联

- 变体一：函数指针与其他可写指针（字符串缓冲区、堆指针）共享 union，任何"先写数据、后调函数"的路径都可能变成任意跳转。
- 变体二：位掩码检查缺陷也可出现在权限位、状态机标志上，凡是复合值低位匹配即可绕过。
- 关联：与堆/栈类函数指针劫持卡的差异在于入口是"合法写入路径把函数指针当成数据指针覆盖"，不需要越界或 UAF。

## 检测与防御

- 审计时对 union 中出现函数指针的成员逐一追踪：任何对兄弟成员的写都会改写函数指针；
- 类型检查用精确比较/枚举 switch，避免位掩码 AND 的"复合值通过低位检查"；
- 编译期开启 `-fstack-protector` 之外还应避免 RWX：数据缓冲区不要同时可写可执行（W^X），RC4 状态等数据页用 `PROT_READ|PROT_WRITE`；
- 启用 CFG/CET 等控制流完整性缓解，间接调用目标受限。
