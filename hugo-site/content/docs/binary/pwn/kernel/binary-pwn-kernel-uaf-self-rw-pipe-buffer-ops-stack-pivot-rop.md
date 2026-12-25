---
id: binary-pwn-kernel-uaf-self-rw-pipe-buffer-ops-stack-pivot-rop
title: 内核 UAF 对象自带读写：与 kmalloc-1k pipe_buffer 重叠读 ops 泄内核基址，篡改 release 经 push-rsi 栈迁移 ROP 提权
type: scenario
domain: binary
path: binary/pwn/kernel
technique: kernel-uaf-self-readwrite-pipe-buffer-ops-release-stack-pivot-rop
tags:
- kernel-pwn
- linux-kernel
- uaf
- pipe-buffer
- ops-hijack
- stack-pivot
- rop
- commit-creds
- kaslr-leak
- heap-spray
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1112
  verified_at: '2026-12-13T03:52:43+08:00'
  notes: 已对照原文全文与全部19张图片核对：模块 ioctl 0分配1024/1释放、read/write经check_object_size在悬空指针上收发，pipe_buffer数组占位、0x10处ops泄anon_pipe_buf_ops、close触发release经push rsi栈迁移ROP均与原文一致。已修正ioctl命令语义表述、伪ops表位置（原文指向用户态buf+0x18依赖SMAP关闭）、移除正文CTF字样并补全PoC占位符
url: /docs/binary/pwn/kernel/binary-pwn-kernel-uaf-self-rw-pipe-buffer-ops-stack-pivot-rop/
draft: false
kb_aliases:
- UAF 自读写 pipe_buffer ops 劫持
- pipe_buf_operations release 栈迁移
- push rsi pop rsp 栈迁移
- pipe_buffer ops 泄露内核基址
- kmalloc-1k pipe_buffer 重叠
---

## 一句话结论

当内核模块提供“任意大小 kmalloc + kfree 后不清指针”的 UAF，且其 read/write 文件操作直接对悬空指针做 `copy_to_user/copy_from_user` 时，攻击者把一个 1024 字节 UAF 槽与管道的 `pipe_buffer` 数组（16×40=640 字节，落 kmalloc-1k）重叠：先读出 `pipe_buffer[0].ops`（指向 `anon_pipe_buf_ops` 的 .text 指针）恢复 KASLR 基址，再原地改写 `ops` 指向伪造的 `pipe_buf_operations`，把 `release` 设为 `push rsi; pop rsp` 栈迁移 gadget；关闭管道触发 `ops->release(pipe, buf)` 后 rsp 落到该 pipe_buffer 上执行 `commit_creds(init_cred)` 的 ROP，返回用户态即 root。整个过程不需要 msg_msg/sk_buff，利用自带的读写原语直接完成泄露与篡改。

## 原理

- **入口原语**：模块 ioctl 用命令值区分分配/释放——命令为 0 时按第三参数大小 `kmalloc(size)`，为 1 时 `kfree(buf)` 但保留设备上下文里的指针（原文反编译为 `if (cmd) { if (cmd==1) kfree(*ptr); } else { *ptr = kmalloc(size, ...); }`）；其 `read`/`write` 文件操作取该指针直接 `copy_to_user`/`copy_from_user`，仅经过 `check_object_size` 的越界检查。于是释放后该槽既在 freelist 上、又能被继续读写，形成自带读写原语的 UAF。
- **重叠对象选择 pipe_buffer**：`pipe()` 创建管道时 `alloc_pipe_info()` 以 `kcalloc(16, sizeof(struct pipe_buffer))` 一次申请 640 字节，落在 kmalloc-1k；向管道写入 1 字节后 `pipe_buffer[0]` 被初始化为 `{page, offset=0, len=1, ops=&anon_pipe_buf_ops, flags}`。UAF 槽释放后由管道缓冲数组占位，模块 read 即可读出该结构。
- **泄露 KASLR**：`pipe_buffer->ops`（偏移 0x10）指向内核 .text 中的 `anon_pipe_buf_ops`；读出后减去目标内核该符号的已知偏移即得 vmlinux 基址，进而算出 `init_cred`、`commit_creds`、`swapgs_restore_regs_and_return_to_usermode` 与各 gadget 地址。
- **劫持控制流**：`close()` 关闭管道时 `free_pipe_info()` 对每个 `buf->ops != NULL` 的槽调用 `pipe_buf_release(pipe, buf)`，其内部先取 `ops = buf->ops; buf->ops = NULL;` 再调用 `ops->release(pipe, buf)`。攻击者用模块 write 原地覆盖 pipe_buffer 数组：把 `ops` 指向攻击者控制的伪造 `pipe_buf_operations` 表（原文 exp 直接指向用户态缓冲区 `buf+0x18`，依赖目标内核 SMAP 关闭；若要求内核地址则需把伪表布置进已知可控的内核块），`release` 填 `push rsi; pop rsp; pop rbp; ret` 一类栈迁移 gadget。
- **栈迁移与 ROP**：调用 `release` 时 rsi 正是第二个参数 `pipe_buffer *`，即被覆盖的数组地址；`push rsi; pop rsp` 后 rsp 指向攻击者布置的 ROP 链（随后 `add rsp 0x20; ret` 跳过表头），链为 `pop rdi; ret` → `init_cred` → `commit_creds` → `swapgs_restore_regs_and_return_to_usermode` → iretq 帧（cs/rflags/rsp/ss）→ 用户态 `getshell`。ROP 链全程只用内核 gadget 与 init_cred，不 ret2usr；若伪 ops 表放在用户态，则要求 SMAP 关闭（原文 exp 即如此）。
- **为什么成立**：pipe_buffer 数组同时具备三个条件——大小可控地落在常用 kmalloc-1k、内含指向 .text 的 ops 指针（天然 KASLR 泄露）、并且 ops 指向的函数表会被 `release(pipe, buf)` 间接调用且第二参数指向自身（天然栈迁移锚点）。模块自带的 read/write 让“泄露→原地改写→触发”在一个对象上闭环，比无读写场景依赖 msg_msg/sk_buff 的两次占位更直接。

## 触发条件

- 内核模块存在“按大小分配 + 释放后不清指针”的 UAF，且 read/write 对悬空指针直接 `copy_to/from_user`（大小不超过原分配时 `check_object_size` 不拦）。
- SLUB 分配器，未开启 KASAN/KFENCE 等会直接报错停止的调试设施；目标内核的结构偏移与 gadget 已知（或可通过 vmlinux 计算）。
- 可创建管道并向其写入数据（非特权用户通常允许），可绑核以提高堆喷稳定性。
- `pipe_buf_operations->release` 的间接调用未被内核 CFI 拦截（一般演练内核/未开 CFI 时成立）。

## 利用步骤

1. ioctl 以大小 1024 分配对象，再 ioctl 释放，得到 kmalloc-1k 的 UAF 槽（指针仍可读写）。
2. 创建若干管道并各写 1 字节，触发 `pipe_buffer` 数组分配；其中某个数组会占住该槽。
3. 用模块 read 读取槽前段（如 192 字节），取偏移 0x10 处的 `ops`，减 `anon_pipe_buf_ops` 偏移得到内核基址，计算 `init_cred`、`commit_creds`、`swapgs_restore_regs_and_return_to_usermode`、各 gadget。
4. 在用户缓冲区构造伪造 pipe_buffer：`ops` 指向攻击者构造的伪 ops 表（原文指向用户态缓冲区 `buf+0x18`），`release = push rsi; pop rsp; pop rbp; ret`；其后布置 `pop rdi; ret`、`init_cred`、`commit_creds`、KPTI trampoline、iretq 帧与 `getshell` 地址（原文另有 `add rsp 0x20; ret` 用于按实际栈布局跳过表头）。
5. 用模块 write 把伪造内容写回 UAF 槽（覆盖 pipe_buffer 数组）。
6. 关闭全部管道，`ops->release` 触发栈迁移执行 ROP，`commit_creds(init_cred)` 后返回用户态起 shell，得到 root。

## PoC

```c
int fd = open("/dev/vuln", O_RDWR);
ioctl(fd, 0, 1024);              // kmalloc(1024)
ioctl(fd, 1);                    // kfree(buf)，指针未清 -> UAF

int pfd[8][2];
for (int i = 0; i < 8; i++) { pipe(pfd[i]); write(pfd[i][1], "1", 1); }

char buf[1024] = {0};
read(fd, buf, 192);              // 读重叠的 pipe_buffer 数组
size_t ops = *(size_t *)&buf[0x10];        // anon_pipe_buf_ops
size_t base = ops - ANON_PIPE_BUF_OPS_OFF; // 内核基址

// buf 内构造：ops -> 伪 ops 表；release = push rsi; pop rsp; ...; ROP
*(size_t *)&buf[0x10] = (size_t)(buf + 0x18);                  // ops 指向用户态伪表（SMAP 关闭；原文做法）
*(size_t *)&buf[0x20] = base + PUSH_RSI_POP_RSP_POP_RBP_RET_OFF; // 伪表 release 槽，指向栈迁移 gadget
// 其后按原文布局补 pop rdi; ret / init_cred / commit_creds / KPTI trampoline / iretq 帧 / getshell
write(fd, buf, 500);             // 覆盖 pipe_buffer

for (int i = 0; i < 8; i++) { close(pfd[i][1]); close(pfd[i][0]); } // 触发 release
```

（伪 ops 表与 ROP 的具体偏移需按目标内核 `struct pipe_buffer`/gadget 调整；示例省略了伪表地址的精确计算。）

## 变体与关联

- 若模块只写不读，可改用同一块内已知指针/msg_msg 伪造等方式先取得堆地址；若完全没有读写，则需要 msg_msg/sk_buff 辅助泄露与回写。
- 与既有卡 [[binary-pwn-kernel-d3kheap-refcount-double-free-uaf-msg-msg-skbuff-pipe-rop]] 共用“pipe_buffer ops 泄露 + release 栈迁移 + commit_creds ROP”的升级模板，但本卡入口是模块自带 read/write 的直接 UAF，不需要 96/0x400 消息队列与 sk_buff 的占位编排，PoC 与触发条件明显不同。
- 与 [[binary-pwn-kernel-cve-2021-22555-msg-msg-oob-double-free-pipe-ops-rop]] 相比，本卡不依赖 netfilter OOB 与 double free 转 UAF。
- 变体：`pipe_buffer` 的 `ops` 也可指向用户态（SMAP 关闭时）或跨 cache 对象；栈迁移 gadget 可换成 `xchg rsp, rsi` 等。

## 检测与防御

- 检测：内核 UAF 槽被重复分配/释放的告警（KASAN）；同一进程大量 pipe 创建后随即 close 且伴随可疑 ioctl 读写；`pipe_buf_operations` 指针落在堆区而非内核 .text（可在调试内核或用 LKRG 类工具观测）。
- 修复模块：释放后立即置空指针并校验对象状态，read/write 必须验证对象仍有效；不要允许用户指定任意分配大小。
- 内核加固：开启 KASAN/KFENCE（生产可不用但应有监控）、SLAB_FREELIST_HARDENED/RANDOM、HARDENED_USERCOPY（只能拦截跨对象拷贝，不防同对象改写）、内核 CFI；限制非特权管道数量与大小。
