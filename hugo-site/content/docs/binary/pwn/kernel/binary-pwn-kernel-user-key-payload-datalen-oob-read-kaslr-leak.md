---
id: binary-pwn-kernel-user-key-payload-datalen-oob-read-kaslr-leak
title: 内核 UAF 无读写原语：user_key_payload 重叠篡改 datalen 用 keyctl_read 越界读，user_free_payload_rcu 泄内核基址后 pipe_buffer ops 劫持提权
type: scenario
domain: binary
path: binary/pwn/kernel
technique: kernel-user-key-payload-datalen-tamper-keyctl-oob-read-kaslr-leak
tags:
- kernel-pwn
- linux-kernel
- uaf
- user-key
- add-key
- keyctl
- oob-read
- kaslr-leak
- pipe-buffer
- ops-hijack
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1112
  verified_at: '2026-12-13T03:52:46+08:00'
  notes: 已对照原文全文与全部19张图片核对：rwmod 仅alloc/free无读写、user_key_payload头部0x10处datalen被UAF覆写为0x2000、keyctl_read按datalen越界读、rcu.func处user_free_payload_rcu泄内核基址、与pipe_inode_info重叠读bufs得pipe_buffer地址、add写回伪造ops/pipe_buffer后close经push rsi栈迁移ROP，均与原文一致；未发现需修改项
url: /docs/binary/pwn/kernel/binary-pwn-kernel-user-key-payload-datalen-oob-read-kaslr-leak/
draft: false
kb_aliases:
- user_key_payload datalen 篡改
- keyctl_read 越界读
- user_free_payload_rcu 泄露内核基址
- add_key 堆喷泄露 KASLR
- pipe_inode_info bufs 泄露 pipe_buffer 地址
---

## 一句话结论

当内核模块只提供“任意大小 kmalloc + 释放后不清指针”的 UAF、没有任何 read/write 时，可用 `add_key("user", ...)` 分配的 `user_key_payload` 占位并与 UAF 槽互相覆盖，篡改其位于数据头部的 `unsigned short datalen`，再调用 `keyctl_read` 让内核按被放大的长度 `memcpy` 越界读出整段 slab；被释放 key 的 `rcu_head.func` 已被内核写成 `user_free_payload_rcu`（.text 指针），扫描越界数据即恢复 KASLR 基址；继续让 key payload 与 `pipe_inode_info` 重叠可读出 `pipe->bufs` 得到 pipe_buffer 堆地址，最后用同一 UAF 写回伪造的 `pipe_buffer`/`pipe_buf_operations`（release 为 `push rsi; pop rsp` 栈迁移），关闭管道触发 `release` 执行 `commit_creds(init_cred)` ROP 提权。

## 原理

- **user_key_payload 布局**：`add_key("user", desc, payload, plen, KEY_SPEC_PROCESS_KEYRING)` 最终用 `kmalloc(sizeof(struct user_key_payload) + plen)` 存放 payload。结构为 `struct rcu_head rcu`（next/func，0x00-0x0f）、`unsigned short datalen`（0x10）、`char data[]`（0x18 起）。`datalen` 紧挨数据头部，只要该对象能被部分覆盖（UAF 再分配、溢出、重叠写），就能被改成远大于实际数据的值。
- **keyctl_read 是长度受控的读回通道**：`user_read()` 取 `upayload->datalen` 作为返回值，并把拷贝长度 `buflen = min(buflen, upayload->datalen)`，然后 `memcpy(buffer, upayload->data, buflen)`。datalen 被改成 0x2000 后，一次 `keyctl_read` 即可把本对象之后整段 slab（相邻 key、模块对象、空闲块）读回用户态——这是一个“放大倍数可调”的内核堆越界读。
- **`.text` 指针留在被释放的头部**：user key 被释放（revoke/过期）时，内核把 `rcu_head.func` 赋为 `user_free_payload_rcu`（内核 .text 中的函数）。该指针停留在已释放对象的 0x08 偏移处；越界读扫描到“高地址、低 12 位等于 user_free_payload_rcu 页内偏移”的值，减去该符号偏移即得 vmlinux 基址，绕过 KASLR。
- **堆地址泄露**：`pipe_inode_info`（约 176 字节，落 kmalloc-192）中的 `bufs` 指向 `pipe()` 时动态分配的 `pipe_buffer` 数组（16×40=640，落 kmalloc-1k）。让 `user_key_payload` 与 `pipe_inode_info` 通过 double free/UAF 链重叠后 `keyctl_read` 读出 `pipe->bufs`，即得到 kmalloc-1k 中 pipe_buffer 数组的堆地址，为伪造与覆盖提供落点。
- **升级为控制流劫持**：`close()` 管道触发 `free_pipe_info → pipe_buf_release`，即 `ops = buf->ops; buf->ops = NULL; ops->release(pipe, buf)`。用 UAF 的再次分配把伪造 `pipe_buffer` 写回（`ops` 指向伪造表、`release = push rsi; pop rsp` 栈迁移 gadget），rsi 指向 pipe_buffer 自身，rsp 迁移后执行 `pop rdi; ret → init_cred → commit_creds → swapgs_restore_regs_and_return_to_usermode → iretq → getshell`，得到 root。
- **为什么成立**：user key 子系统把“用户可控数据 + 可篡改长度字段 + 官方读回接口”放在同一个对象里，天然是越界读放大器；释放时的 rcu 回调指针又天然提供 .text 泄露；而 pipe_inode_info→pipe_buffer 的二级指针关系和 pipe_buffer 的 ops 间接调用提供了从堆地址到 RIP 的完整升级路径。

## 触发条件

- 内核模块存在“按用户大小分配 + 复制用户数据 + 释放不清指针”的 UAF（本场景中模块无 read/write，只有 alloc/free）。
- 系统允许非特权用户使用 user keyring：`add_key`/`keyctl`（`CONFIG_KEYS=y`，key quota 未耗尽）。
- SLUB 分配器，未开 KASAN/KFENCE；目标内核 gadget/符号偏移已知；可创建管道。
- 能通过重复释放/再分配让同一 kmalloc-192/1k 槽在模块对象、user_key_payload、pipe_inode_info 之间重叠（SLUB 头对象检查可用中间占位绕过）。

## 利用步骤

1. 模块 add 分配 192 字节对象并 del 释放，得到不复位的悬空槽。
2. 用 40 个 `add_key("user", ...)` 分配 payload 长度 168 的对象（0x18+168=192，kmalloc-192）占位，使某个 key payload 落在该槽。
3. 再次 del 把该 key payload 释放（key 仍持有悬空指针）；随后用模块 add 反复分配 192 字节并复制伪造头部（`rcu.next/func=0、datalen=0x2000`），命中该 key 的 payload 槽，篡改 datalen。
4. 逐个 `keyctl_read(key, buf, 0x4000)`：返回长度大于 192 的即 victim key；在其越界数据中按低 12 位匹配 `user_free_payload_rcu` 扫描 .text 指针，得到内核基址。
5. 用同样的重叠手法让另一个 `user_key_payload` 与 `pipe()` 分配的 `pipe_inode_info` 重叠，`keyctl_read` 读出 `pipe->bufs`，得到 pipe_buffer 数组堆地址。
6. 计算 `commit_creds`、`init_cred`、`swapgs_restore_regs_and_return_to_usermode` 与栈迁移 gadget；通过模块 add 把伪造 pipe_buffer（ops 指向伪表、release 为栈迁移）写回与 pipe_buffer 数组重叠的槽。
7. `close()` 管道触发 `ops->release`，栈迁移执行 ROP，`commit_creds(init_cred)` 后返回用户态起 shell。

## PoC

```c
// 1) 制造 UAF：模块 alloc 192 + free 不清指针
add(0, 192, user_buf);
del(0);

// 2) 40 个 user key 占位（payload 168 => 对象 0x18+168 = 192）
int keys[40];
char desc[64], data[168] = {0};
for (int i = 0; i < 40; i++) {
    snprintf(desc, sizeof(desc), "k%d", i);
    keys[i] = syscall(__NR_add_key, "user", desc, data, 168, KEY_SPEC_PROCESS_KEYRING);
}

// 3) 再次释放该槽后，用模块 add 覆盖 key payload 头部，篡改 datalen
del(0);
size_t hdr[24] = {0};
hdr[2] = 0x2000;               // 覆盖 0x10 偏移的 unsigned short datalen
for (int i = 0; i < 80; i++) add(0, 192, hdr);

// 4) 越界读放大并搜寻 user_free_payload_rcu 泄露内核基址
for (int i = 0; i < 40; i++) {
    long n = syscall(__NR_keyctl, KEYCTL_READ, keys[i], out, 0x4000);
    if (n > 192) { /* victim：在 out 中扫描 rcu.func 指针恢复 KASLR */ }
}
```

（重叠 pipe_inode_info 与最终伪造 pipe_buffer 的编排见正文步骤 5-7；具体偏移随内核版本变化。）

## 变体与关联

- 同型“长度字段篡改放大读”还有 msg_msg 的 `m_ts` 与 sk_buff 等；本条依赖 key 子系统的 `datalen` + `keyctl_read` 官方读回接口，适用于模块完全没有 read 的场景。
- 与 [[binary-pwn-kernel-cve-2023-5345-smbfs-fsconfig-double-free-ovl-dir-file-rop]] 同样把 `user_key_payload` 当作读回通道，但该卡是“合法 datalen + 与 shm_file_data 重叠”读 vm_ops；本卡是重叠写篡改 datalen 后越界读，并利用释放后 `user_free_payload_rcu` 留存的 .text 指针，触发条件与 PoC 明显不同。
- 收尾的 pipe_buffer ops 栈迁移与 [[binary-pwn-kernel-d3kheap-refcount-double-free-uaf-msg-msg-skbuff-pipe-rop]]、[[binary-pwn-kernel-uaf-self-rw-pipe-buffer-ops-stack-pivot-rop]] 共用；本卡的价值在前半段的“无读写 UAF → user_key 越界读泄 KASLR/堆地址”。
- 变体：key payload 与 `pipe_inode_info` 重叠读 `bufs` 的思路可换成其它带“指针指向可控分配”的结构；datalen 也可用溢出或跨 cache 重分配改写。

## 检测与防御

- 检测：短时间大量 `add_key`/`keyctl_read` 且返回长度异常大于 payload、key quota 异常消耗；同一 kmalloc 槽在不同对象间反复释放（KASAN/内核审计）；pipe 创建后紧跟异常 close 的序列。
- 修复模块：释放后置空指针、用 null 检查/引用计数防重复释放；对 alloc 大小与 copy 长度做上限校验。
- 内核加固：限制非特权 user keyring 配额（`/proc/sys/kernel/keys/*`）、开启 KASAN/KFENCE、SLAB_FREELIST_HARDENED/RANDOM、CFI；生产环境监控 user key 滥用。
