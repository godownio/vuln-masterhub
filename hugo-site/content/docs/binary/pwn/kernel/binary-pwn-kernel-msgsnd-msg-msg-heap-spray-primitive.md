---
id: binary-pwn-kernel-msgsnd-msg-msg-heap-spray-primitive
title: 内核堆喷原语 msgsnd/msg_msg：0x30 头不可控、其后数据用户可控，按同 cache 复用 UAF 块
type: scenario
domain: binary
path: binary/pwn/kernel
technique: kernel-msgsnd-msg-msg-heap-spray
tags:
- kernel
- pwn
- linux-kernel
- heap-spray
- msgsnd
- msg-msg
- uaf
- exploitation-primitive
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1270
  verified_at: '2026-12-14T20:22:29+08:00'
  notes: 已对照原文与图01-06核对：msgsnd→ksys_msgsnd→do_msgsnd→load_msg→alloc_msg 调用链、msg_msg 头 0x30（原文 48 字节）不可控、mtext 从 0x30 偏移开始、96-0x30 的尺寸换算、mtype>0、约 120 次发送等均与原文一致；图05 显示 msgsnd 版利用经 page fault dmesg 泄露 kernel base，图06 uid=0 证明该原语在完整链中打通。卡片定位为原语卡，与既有 sendmsg 全链卡互补，dedup 其余候选均为 related。教学驱动无受影响版本。无比赛名。
url: /docs/binary/pwn/kernel/binary-pwn-kernel-msgsnd-msg-msg-heap-spray-primitive/
draft: false
kb_aliases:
- msgsnd 堆喷
- msg_msg 堆喷
- 消息队列堆喷射
- 0x30 头不可控
- System V 消息堆喷
- load_msg alloc_msg
---

## 一句话结论

`msgsnd` 会在内核 `kmalloc(sizeof(struct msg_msg)+alen)` 并把用户 `mtext` 拷贝到 0x30 字节消息头之后；把消息数据长度设为“目标 cache 大小 - 0x30”，连续发送即可回收同尺寸的悬空/UAF 块并控制头部之后的内容——与 `sendmsg` 的 `msg_control` 不同，前 0x30 字节由内核填写、不可控，伪造对象的敏感字段必须布局在 0x30 偏移之后。

## 原理

- 调用链：`msgsnd` → `ksys_msgsnd`（取 `mtype`，要求 >0）→ `do_msgsnd` → `load_msg` → `alloc_msg`。`msgsz` 受 `ns->msg_ctlmax`（MSGMAX，默认 8192）限制，负值/超限直接 -EINVAL。
- `alloc_msg(len)`：`alen = min(len, DATALEN_MSG)`，其中 `DATALEN_MSG = PAGE_SIZE - sizeof(struct msg_msg)`；首块为 `kmalloc(sizeof(msg_msg) + alen)`。`sizeof(struct msg_msg)` 在 64 位内核为 0x30，因此实际分配大小 = 0x30 + 用户数据长度（按 slab cache 向上取整）。
- `load_msg` 把用户 `mtext` 用 `copy_from_user(msg + 1, src, alen)` 拷贝到消息头之后，即用户数据从偏移 0x30 开始；超过一页的消息会再分配 `msg_msgseg` 段链，但单段利用通常只发一页内的小消息。
- 堆喷用法：若悬空对象位于 kmalloc-96，则发送 `96 - 0x30 = 0x30` 字节的 `mtext`，内核即分配 96 字节块并写入“头部 + 可控数据”；大量发送会不断从同 cache 取块，最终有一个块落在悬空地址上，触发 UAF 时读取的就是攻击者布置的字段（偏移 ≥0x30）。
- 为什么够用：多数被劫持的对象（函数指针、长度、标志位）在 0x30 之后，或可借 0x30 后的可控区间接覆盖；头部字段（`m_list`、`m_type`、`m_ts`、`next`、`security`）不可控，因此不能用于伪造需要头部落点的结构。
- 阻塞与数量：消息队列有字节上限（`msg_qbytes`，默认 16384），大消息发送可能阻塞；原文用 96 字节对象、约 120 次发送即完成喷喷。

## 触发条件

- 目标存在 UAF/悬空 chunk（或需要按固定尺寸布置堆内容的利用阶段），且对象尺寸可由消息大小命中同一 kmalloc cache；
- 进程可调用 `msgget`/`msgsnd`（未被 seccomp 禁用，消息队列资源未被限制）；
- 需要伪造的字段位于对象偏移 0x30 之后，或可通过后续指针间接控制；
- 单条消息大小不超过 `msg_ctlmax`（默认 8192），队列容量足以容纳喷喷次数。

## 利用步骤

1. 计算目标 cache 大小（如 96），用户数据长度取 `cache_size - 0x30`（如 0x30）。
2. `msgget(IPC_PRIVATE, 0644|IPC_CREAT)` 创建队列。
3. 构造 `struct { long mtype; char mtext[len]; }`，`mtype=1`（必须 >0），在 `mtext` 中按“目标字段偏移 - 0x30”布置伪造数据。
4. 制造 UAF（释放目标对象且指针未清空）。
5. 循环 `msgsnd(msqid, &msg, len, 0)`（原文约 120 次）完成喷喷。
6. 触发 UAF 使用点（如调用被覆盖的函数指针）完成控制流劫持。

## PoC

```c
int new_len = 96 - 0x30;                 /* 目标 kmalloc-96，减去 msg_msg 头 */
struct { long mtype; char mtext[new_len]; } msg;
memset(msg.mtext, 0x42, new_len);
/* 伪造字段位于对象偏移 0x38/0x40，则写在 mtext+0x08/0x10 */
*(long *)(msg.mtext + 0x38 - 0x30) = arg;
*(long *)(msg.mtext + 0x40 - 0x30) = target_fn;
msg.mtype = 1;                           /* 必须 > 0 */
int msqid = msgget(IPC_PRIVATE, 0644 | IPC_CREAT);

/* 制造 UAF 后喷喷并触发 */
for (int i = 0; i < 120; i++)
    msgsnd(msqid, &msg, sizeof(msg.mtext), 0);
```

## 变体与关联

- [[binary-pwn-kernel-uaf-sendmsg-msg-control-call-hijack-cr4-ret2usr]]：`sendmsg` 的 `msg_control` 堆喷（>44 字节时 `sock_kmalloc`，整块内容完全可控），与本卡互补。
- [[binary-pwn-kernel-cve-2021-22555-msg-msg-oob-double-free-pipe-ops-rop]]：msg_msg 作为越界/双重释放对象的利用实例（消息大小 `0x1000-0x30` 的用法）。
- [[binary-pwn-kernel-sock-refcount-race-lock-sock-double-free]]：对比 `msg_msg` 头不可控与 skb 数据区完全可控的选择依据。
- 变体：其它可控堆喷载体——`sk_buff`、`pipe_buffer`、`seq_operations`、`tty_struct`、`setxattr`、`add_key`；消息段链可构造超过一页的分布。
- 边界：seccomp 禁用消息队列、`RLIMIT_MSGQUEUE`/`msg_qbytes` 限制、消息头字段参与链表校验（`m_list` 被破坏会触发 unlink 检查）时需调整；`CONFIG_SLAB_FREELIST_HARDENED/RANDOM` 降低命中率。

## 检测与防御

- 检测：短时间大量 `msgget/msgsnd` 且消息尺寸固定、与某驱动对象 cache 尺寸吻合；进程同时操作字符设备 ioctl 与消息队列；内核崩溃日志出现 `msg_msg` 链表异常。
- 防御：seccomp/容器策略限制 `msgsnd`（不需要消息队列的业务）；限制 `RLIMIT_MSGQUEUE` 与队列数量；开启 `SLAB_FREELIST_HARDENED/RANDOM`、KASAN；修复 UAF 根因（释放后置空指针）。
