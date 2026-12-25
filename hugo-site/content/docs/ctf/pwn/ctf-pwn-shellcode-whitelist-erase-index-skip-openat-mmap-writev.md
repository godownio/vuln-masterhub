---
id: ctf-pwn-shellcode-whitelist-erase-index-skip-openat-mmap-writev
title: Shellcode 白名单检测用 erase 删块却不回退循环索引：同一块连续输入两次即可保留非法字节，再用 openat+mmap+writev 绕过禁 read/write/open 的 seccomp
type: scenario
domain: ctf
path: ctf/pwn
technique: shellcode-whitelist-erase-index-skip-sandbox-openat-mmap-writev
tags:
- ctf
- pwn
- shellcode
- seccomp
- sandbox
- whitelist-bypass
- erase
- index
- openat
- writev
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1104
  verified_at: '2026-12-13T02:19:38+08:00'
  notes: 已对照原文全文与25张图核对：32字节分块/GetBlockIdx=(cur-base)>>5/白名单逐字符比较/vector erase前移--finish且循环i不回退/mprotect(0xD000721,0x4000,6)/seccomp号(59,322,2,0,19,295,327,17,296,328,1,40)均与截图一致；重复输入绕过与openat+mmap+writev逻辑正确；未复跑
url: /docs/ctf/pwn/ctf-pwn-shellcode-whitelist-erase-index-skip-openat-mmap-writev/
draft: false
kb_aliases:
- erase 不回退循环索引
- 删除元素后跳过下一块
- shellcode 字符白名单绕过
- 非法块重复输入两次
- 32 字节块 shellcode 校验绕过
- openat mmap writev 读 flag
- 只过滤 syscall 号的沙盒绕过
---

## 一句话结论

程序把 shellcode 按 32 字节分块存进 vector，执行前逐块用“只允许字母数字”的函数检查，非法块用 `vector::erase` 删除；但 erase 的实现是把后续元素前移一格再 `--finish`，外层循环 `i` 没有回退，被前移进删除位置的下一块因此逃过检查——把每个含非法字节的块连续输入两次（第一次被删、第二次前移后被跳过）就能让任意机器码存活到执行阶段；再配合只按 syscall 号拦截的 seccomp（禁 read/write/open/execve/sendfile 等，放行 openat/mmap/writev），用 openat 打开 flag、mmap 映射后用 writev 输出即可完成读取。

## 原理

- **分块存储模型**：每次输入创建一个 32 字节的块，块指针每次都前进 32；块数量 `GetBlockIdx = (cur - base) >> 5`，取块 `GetBlock(i) = base + 32*i`。检查函数把每块当作以 NUL 结尾的 C 字符串处理（`std::string(v2)`），所以实际检查的是这一行输入的可见内容。
- **白名单检查本身是对的**：逐字符判断 `c > '/' && c <= '9' || c > '@' && c <= 'Z' || c > '`' && c <= 'z'`，即仅 `[0-9A-Za-z]` 通过；shellcode 机器码几乎必然含非法字节。
- **漏洞在删除逻辑与循环的配合**：`std::vector::_M_erase` 把 `[position+1, end)` 整体前移一格并 `--_M_finish`，即“删掉一个块，后面的块整体前移”。检查循环对所有块执行 `for (i = 0; i < GetBlockIdx(); ++i)`，某块非法时调用删除后仍然 `i++`，于是**前移到 i 位置的那一块从未被检查**。
- **为什么重复输入能保住代码**：把同一块（例如 8 字节机器码行）连续输入两次，存储变成 `[bad, bad, 后续块...]`；检查到第一个 bad 时将其删除，第二个 bad 前移到它的位置，`i` 已自增，第二个 bad 被跳过并保留。其余块顺序不变，最终执行时的字节流与原始 shellcode 一致。若某块恰好全为字母数字则直接保留，无需重复。
- **执行阶段的 mprotect + 固定地址**：程序把通过的字节拷到固定页，`mprotect(page, 0x4000, 6)` 后直接跳转执行；因此只要向量里的内容正确，就能运行任意代码。
- **seccomp 的过滤面**：`seccomp-tools dump` 可见过滤器按 `syscall number` 逐个 kill：execve(59)、execveat(322)、open(2)、read(0)、readv(19)、pread64(17)、preadv(295)、preadv2(327)、pwritev(296)、pwritev2(328)、write(1)、sendfile(40)；未列入的 syscall 全部 ALLOW，其中就包括 openat(257)、mmap(9)、writev(20)。
- **ORW 替代链**：`openat(AT_FDCWD, "/flag", 0)` 打开文件得到 fd；`mmap(fixed_addr, 0x100, PROT_READ, MAP_SHARED, fd, 0)` 把文件内容映射到已知地址；`writev(1, &{fixed_addr, 0x100}, 1)` 输出内容。全程不需要 read/write/open，绕过黑名单。

## 触发条件

- 程序接收 shellcode 并按固定大小分块存储，执行前逐块做字符白名单/黑名单检查。
- 检查循环在删除非法块后没有回退下标（未 `i--`、未重新检查同一下标）。
- 执行阶段在 `mprotect` 后直接跳转运行通过检查的内容（或等价的可执行内存）。
- seccomp 只按 syscall 号过滤且遗漏了可替代的调用（openat/mmap/writev 等），或只 ban 了 execve 系。

## 利用步骤

1. 逆出输入→块存储的逻辑：每块 32 字节、索引 `(cur-base)>>5`、取块 `base+32*i`。
2. 逆出检查函数（纯字母数字白名单）与删除函数（`vector::erase`：后续元素前移、长度减一）。
3. 通读检查循环，确认删除后 `i` 仍自增，被前移的下一块不会被检查。
4. 写输入辅助函数：每次发送 8 字节机器码片段（或以块为单位）；若该片段含非字母数字，就连续发送两次，让第一次被删、第二次存活。
5. 用 `seccomp-tools dump` 确认被 kill 的 syscall 列表，挑选未被禁止的 openat/mmap/writev 组合。
6. 构造 shellcode：openat 打开目标文件 → mmap 把内容映射到固定地址 → writev 输出到 stdout（或 connect+dupsh 反弹到外部）。
7. 触发 run，读取 flag。

## PoC

输入辅助（含非法字符的块发两次；原文按 8 字节一行输入）：

```python
def sp_input(byte_str):
    for i in range(0, len(byte_str), 8):
        chunk = byte_str[i:i + 8]
        input(chunk)                      # 发送一块
        if re.search(rb'[^a-zA-Z0-9]', chunk):
            input(chunk)                  # 非法块重复一次，第一份被 erase，第二份存活
```

openat + mmap + writev 读文件（x86_64，对应 syscall 号：openat=257、mmap=9、writev=20）：

```python
shellcode  = shellcraft.openat(0, "/flag")            # fd = openat(AT_FDCWD, "/flag", 0)
shellcode += '''
    mov rdi, 0x777721000
    mov rsi, 0x100
    mov rdx, 1          /* PROT_READ */
    mov r10, 1          /* MAP_SHARED */
    mov r8, 3           /* fd（openat 返回值） */
    mov r9, 0
    mov rax, 9          /* mmap */
    syscall

    push 1
    pop rdi             /* stdout */
    push 0x1
    pop rdx             /* iovcnt = 1 */
    push 0x100
    mov rbx, 0x777721000
    push rbx            /* iov_base */
    mov rsi, rsp        /* iov 数组在栈上 {base, len} */
    push 20             /* SYS_writev */
    pop rax
    syscall
'''
```

说明：原文在本地跑通并以 writev 输出 flag；示例中的 fd 值、mmap 地址与偏移随题目二进制调整；本卡未复跑。

## 变体与关联

- 变体（绕过手法）：删除后不回退下标可出现在任何“边遍历边删除”的白名单过滤中（含字符串过滤、日志清洗）；等价变体是倒序遍历删除（安全）与正序遍历删除（不安全）。
- 变体（沙盒）：seccomp 放行 openat 但禁 open/read/write 时，除 mmap+writev 还可用 sendfile、splice、pread64 等未禁组合；只禁 execve 时可直接 execve("/bin/sh")。
- 关联：[[ctf-pwn-shellcode-byte-whitelist-imul-add-xor-shmget-orw]]（字节白名单下用算术构造 syscall 的 ORW）、[[ctf-pwn-shellcode-16byte-whitelist-17th-unchecked-pop-ret-syscall]]（白名单只查前 16 字节的漏检）、[[ctf-pwn-offbyone-tcache-stdout-leak-mprotect-orw-sandbox]]（mprotect+ORW 沙盒绕过）。
- 边界：若检查循环在删除后正确地停留在同一下标（或倒序删除），重复输入会把所有副本删光；若执行前对最终向量再做一次完整校验，本绕过失效。

## 检测与防御

- 防御：遍历中删除必须回退下标（`i--`）或改用 remove_if/倒序删除；对最终拼接结果在执行前做一次完整复检，而不是依赖单次逐块检查。
- 防御：白名单/沙盒的判定应基于实际执行语义而非输入片段；seccomp 至少同时限制替代 syscall 组（openat/mmap/sendfile/splice），或直接禁止在沙盒内执行任意代码。
- 检测：同一输入流中出现相邻完全相同的块（重复提交特征）；检查函数被调用次数与块数量不一致；mprotect PROT_EXEC 落在非常规页后立即跳转；进程出现 openat/mmap/writev 组合的异常调用序列。
