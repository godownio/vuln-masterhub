---
id: binary-pwn-heap-protobuf-size-overread-tcache-io-list-all-house-of-cat-orw
title: protobuf 堆题 chunk_sizes 与真实块大小解耦：edit 越界写/超长 show 泄 libc 与堆，tcache 毒化 _IO_list_all 走 House of Cat 栈迁移读 ORW（glibc 2.39）
type: scenario
domain: binary
path: binary/pwn/heap
technique: protobuf-size-overread-tcache-io-list-all-house-of-cat-orw
tags:
- pwn
- heap
- protobuf-c
- tcache
- safe-linking
- io-list-all
- house-of-cat
- setcontext
- orw
- glibc-2.39
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1048
  verified_at: '2026-12-10T16:46:44+08:00'
  notes: 已对照原文全文与全部24张图片核对：01主循环4字节长度为payload长度、malloc后read再protobuf_c_message_unpack；10/11描述符与option/add/free/edit/show/exit分发；13 edit校验index<0x10且chunk_sizes<=0x500、memcpy长度取min(chunk_sizes,content长度)、qword_50E0存show长度；16 unsorted 0x2d0块fd/bk=main_arena与相邻0x410分配块；17堆指针泄露；18 bins现场；20 exit路径read(0,buf,0x100)syscall；22栈迁移后ORW链pop rdi /flag/open64/read/write。修正两处表述：edit写入长度实为min(chunk_sizes,heap_content长度)；0x2d0空闲块来源不再断言为攻击者显式free（原文未给出该动作，GDB显示其已存在于堆）。卡片无来源/作者/URL泄漏，exp中glibc 2.39/2.31仅为解题环境不填affected_versions。tpyo部分与既有卡ctf-pwn-snprintf-format-nul-bypass-tcache-overlap-freehook为同一 typo题同链（libc偏移0x1ec980、free_hook-8、stdout/stderr IO leak一致），跳过成立。
url: /docs/binary/pwn/heap/binary-pwn-heap-protobuf-size-overread-tcache-io-list-all-house-of-cat-orw/
draft: false
kb_aliases:
- protobuf 堆溢出
- chunk_sizes 越界
- show 超长读泄 unsorted
- tcache 毒化 _IO_list_all
- House of Cat glibc 2.39
- exit 触发 read ORW
---

## 一句话结论

用 protobuf-c 消息驱动的堆题里，`chunk_sizes` 字段只做了 `<=0x500` 的检查，却同时被当作 edit 的 memcpy 长度上限与 show 的读取长度，完全独立于真实 chunk 容量；对 0x400 的块按 0x500 写可溢出改掉相邻空闲块的 size/内容，按 0x500 读则越界读出 unsorted bin 的 fd/bk 得到 libc，再借释放块读回堆指针；随后用 safe-linking 编码把 tcache fd 毒化到 `_IO_list_all`，在堆上伪造 FILE（`vtable=_IO_wfile_jumps+0x30`、`setcontext+61`），菜单 exit 触发 `_IO_flush_all_lockp` 走 House of Cat 完成栈迁移并 `read` 载入 ORW 链读 flag。

## 原理

- **协议与长度字段**：消息为 `option/chunk_sizes/heap_chunks_id/heap_content`，外层另有 4 字节消息长度。`edit` 分支只校验索引 `<0x10`、`chunk_sizes <= 0x500`，把该值记入大小数组；edit 的 `memcpy` 长度取 `min(chunk_sizes, heap_content 长度)`，`show` 也按该值输出。真实 chunk（如 0x410）的可用区只有 0x408，长度与容量解耦即堆溢出/越界读。
- **泄 libc**：0x410 块之后相邻存在 0x2d0 空闲块位于 unsorted bin，其 fd/bk 指向 main_arena（原文 GDB 可见）；对 0x410 块按 0x500 编辑后 show，越界把 unsorted bin 的 fd/bk 读回，`libc_base = leak - 偏移`。
- **泄堆**：再次编辑把更多内容覆盖进空闲块，show 读回其 bk 位置的堆指针（`heap_base = u64(recv(6)) - 0x2420` 类偏移），或从 safe-linking 编码的 fd 反推。
- **tcache 毒化**：glibc 2.32+ tcache next 以 `next ^ (chunk>>12)` 存储，需用 `heap_base>>12` 异或目标地址；把 `_IO_list_all` 附近的地址（按 16 字节对齐调整）作为目标写入伪造的空闲链 fd，经若干次同尺寸申请后让一次 malloc 返回该全局指针处。
- **House of Cat 触发**：在堆上布置伪造 `_IO_FILE`：`vtable = _IO_wfile_jumps + 0x30`（使刷新时进入 `_IO_wfile_seekoff`）、`_wide_data` 指向伪造区且 `_IO_write_ptr > _IO_write_base`、`_wide_vtable+0x18 = setcontext+61`；`_IO_list_all` 指向该 FILE 后，菜单 `exit` 触发 `_IO_flush_all_lockp`，调用链 `_IO_wfile_seekoff → _IO_switch_to_wget_mode → _IO_WOVERFLOW` 到达 `setcontext+61`，从伪造区取 `rsp` 完成栈迁移。
- **read 载入 ORW**：迁移前把 `rdi/rsi/rdx` 设为 `0/堆缓冲区/0x100`、返回地址设为 libc `read`，程序退出前从 stdin 读入 0x100 字节 ORW 链（open/read/write）到堆并执行，读取 flag。

## 触发条件

- 目标为 protobuf-c 消息接口的堆题，长度字段与真实 chunk 容量解耦（本卡为 Prompt 类题）。
- edit 允许写入长度大于 chunk 可用大小，show 允许按该长度输出；glibc 2.39（有 safe-linking、无 hook）。
- 存在相邻空闲 unsorted bin 块可越界读出 libc 指针，或有其它 libc/堆泄露路径。
- 有菜单 exit 或其它触发 `_IO_flush_all_lockp` 的路径；已知 libc/堆基址与 `_IO_list_all`、`_IO_wfile_jumps`、`setcontext` 偏移。
- flag 不在内存中或环境限制 execve 时用 ORW 而非 system。

## 利用步骤

1. 逆出 protobuf 描述符（option/chunk_sizes/heap_chunks_id/heap_content），导出 pb2 并封装 add/edit/show/free/exit 消息。
2. 布置 0x400 已分配块与相邻 0x2d0 空闲块；`edit(size=0x500)` 写满 0x410 字节越界改写相邻块，`show` 以 0x500 长度读出 unsorted fd/bk，得 libc 基址。
3. 再次溢出写并越界读，得到堆地址（或从 safe-linking fd 反推）。
4. 在可控块内伪造 tcache 链：按 `heap_base>>12 ^ 目标` 写 fd，目标取 `_IO_list_all` 对齐后的地址；连续申请同尺寸 0x78/0x200 块，使一次 malloc 落到 `_IO_list_all` 并把伪造 FILE 地址写入。
5. 在堆上布置伪造 `_IO_FILE`/`_IO_wide_data`/伪 `_wide_vtable` 与 `setcontext+61` 参数、libc `read` 返回地址。
6. 发送 exit 消息触发 FSOP；当进程执行 read 时发送 ORW 链（open `/flag`、read fd=3、write fd=1）。

## PoC

```python
# 关键片段（完整 EXP 见原文，偏移按目标 libc 调整）
add(0x400, 0, b'a'*8)             # 真实块 0x410，后面是 0x2d0 空闲块
edit(0x500, 0, b'a'*0x410)        # chunk_sizes=0x500 > 可用 0x408 → 溢出/超长读
show(0)
libc_base = u64(recvuntil(b'\x7f')[-6:].ljust(8, b'\x00')) - 0x203de0
edit(0x500, 0, b'a'*0x460); show(0)   # 越界读堆指针
heap_base = u64(recv(6).ljust(8, b'\x00')) - 0x2420

# 伪造 tcache 链指向 _IO_list_all（safe-linking 编码）
edit(0x500, 1, b'a'*0x48 + p64(0x21) + b'a'*0x10 + p64(0x20) + p64(0x80)
              + p64((heap_base >> 12) ^ io_list_all))
# ... 申请 0x78 块数次后把伪造 FILE 写到 _IO_list_all 目标处
exit()                            # 触发 _IO_flush_all_lockp → House of Cat → setcontext+61 → read
send(orw_chain)                   # open/read/write /flag
```

```text
伪造 FILE 关键字段：vtable=_IO_wfile_jumps+0x30；wide_data+0x18=1 > +0x20=0；
wide_vtable+0x18=setcontext+61；setcontext 取 rsp 指向堆；返回地址=libc read，rdi=0,rsi=堆,rxd=0x100。
```

## 变体与关联

- 关联：[[binary-pwn-heap-house-of-cat-wfile-seekoff-wide-vtable-bypass-vtable-check]]（House of Cat 机制与两条触发路径）、[[binary-pwn-heap-tcache-poison-io-list-all-house-of-apple2]]（同为 tcache 毒化 `_IO_list_all`，落点换 House of Apple2/system）、[[binary-pwn-heap-protobuf-edit-overflow-tcache-unsorted-safelink-environ-stack-orw]]（同一赛题族的 protobuf 长度解耦溢出，落点为 environ/栈 ROP）。
- 变体：有 hook 的旧 glibc 可直接毒化 `__free_hook`/`__malloc_hook`；有 largebin 能力时可用 largebin attack 改 `_IO_list_all` 而不走 tcache；无 exit 触发点时可用 `__malloc_assert`/stderr 路径触发 House of Cat。
- 边界：长度字段与真实容量一致性校验、show 按实际块大小截断、`_IO_list_all` 写保护或 vtable/wide_vtable 校验、分配失败路径不可达时链失效。

## 检测与防御

- 检测：protobuf 消息中 `chunk_sizes` 大于该索引真实块容量；show 输出包含 libc/堆指针对；退出前 `_IO_list_all` 指向堆地址、FILE vtable 为 `_IO_wfile_jumps+0x30` 等错位值、`setcontext` 从非栈地址取 rsp。
- 修复：长度字段与真实 chunk 容量取 min 并双向校验；edit/show 使用块内记录的容量而非消息字段；退出/刷新前校验 `_IO_list_all` 链表节点落在合法 vtable 段。
- 加固：现代 glibc 的 tcache/safe-linking 与 vtable 校验需结合 seccomp 限制 execve；开启 RELRO/PIE/ASLR 并避免堆布局可预测。
