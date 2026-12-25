---
id: binary-pwn-kernel-dirtypipe-ops-can-merge-pipe-buffer-overwrite
title: Dirty Pipe 变体：合并判断为 ops->can_merge 的内核上篡改 splice 后 pipe_buffer 的 ops，合并写只读文件页缓存
type: scenario
domain: binary
path: binary/pwn/kernel
technique: dirtypipe-ops-can-merge-buffer-swap-overwrite
tags:
- linux-kernel
- dirty-pipe
- pipe-buffer
- page-cache
- can-merge
- ops
- file-overwrite
- data-only
- lpe
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1113
  verified_at: '2026-12-13T03:53:06+08:00'
  notes: 已对照原文全文与19张图核对：图07 uname 5.4.272；图08 pipe_buf_can_merge返回buf->ops==&anon_pipe_buf_ops；图09 struct file中f_mode偏移0x44；图10 alloc_file用filp_cachep；图13/14 vuln_read/vuln_write对private_data的UAF读写；图15 4.9.337 pipe_write合并条件buf->ops->can_merge；图16 pipe_buf_operations.can_merge字段；图18 pipe_buffer数组dump显示+0x10为ops；图19 gdb telescope anon_pipe_buf_ops的can_merge=1；图17 exp输出change successful与flag{test}。卡片为挑战内核4.9.337/5.4.272上适配ops合并判断的手法，非组件版本，未设affected_versions、cve留空，边界正确；无比赛名/来源/URL；与经典flags路线卡及UAF栈迁移卡为同族不同链
url: /docs/binary/pwn/kernel/binary-pwn-kernel-dirtypipe-ops-can-merge-pipe-buffer-overwrite/
draft: false
kb_aliases:
- Dirty Pipe 4.9 适配
- pipe_buffer ops can_merge
- 篡改 pipe_buffer ops 触发合并写
- splice 后改 ops 写只读文件
- anon_pipe_buf_ops 复用
---

## 一句话结论

在 `pipe_write` 的合并写判断改为 `buf->ops->can_merge`（或 `buf->ops == &anon_pipe_buf_ops`）的内核上，经典 Dirty Pipe 用"灌满管道留下 `PIPE_BUF_FLAG_CAN_MERGE` 标志"的手法失效；若另有一个 UAF/任意读写原语，可以把 `splice()` 进来的只读文件 `pipe_buffer` 的 `ops` 改成泄露到的 `anon_pipe_buf_ops`（`can_merge=1`）并把 `offset/len` 清 0，随后 `write()` 就会沿合并分支写进该 buffer 指向的只读文件页缓存，覆写只读可执行文件完成提权。

## 原理

- **`struct pipe_buffer` 布局**（64 位，40 字节）：`page`(+0x00)、`offset`(+0x08)、`len`(+0x0c)、`ops`(+0x10)、`flags`(+0x18)、`private`(+0x20)。一次 `pipe_write` 先看最后一个未满 buffer 能否合并：老内核看 `buf->flags & PIPE_BUF_FLAG_CAN_MERGE`；4.9.337 等版本改为 `buf->ops->can_merge && offset + chars <= PAGE_SIZE`；5.4.272 等版本进一步简化为 `buf->ops == &anon_pipe_buf_ops`。
- **`splice(file→pipe)` 的 buffer 不可合并**：`copy_page_to_iter_pipe()` 把文件页缓存页挂到 `pipe_buffer->page` 时设置 `buf->ops = &page_cache_pipe_buf_ops`，其 `can_merge = 0`，因此后续 `write()` 不会走合并分支，经典 flags 手法在这种内核上无效。
- **anon buffer 的 ops 可合并**：普通 `write(pipe)` 新建 buffer 时用 `anon_pipe_buf_ops`，其 `pipe_buf_operations.can_merge = 1`（gdb 查看该 ops 结构 +0x0 为 1）。只要环形队列里还留着一个由 `write` 创建的 buffer，就能从这个 buffer（或数组其它位置）泄露到真实的 `anon_pipe_buf_ops` 地址。
- **用任意写完成"ops 替换"**：先 `write` 8 字节造 anon buffer、再 `splice` 1 字节目标文件页，使数组中出现 `[anon buffer][page_cache buffer]` 相邻结构；用 UAF/任意读写拿到该 pipe_buffer 数组后，把 anon buffer 的 `ops` 值写进 page_cache buffer 的 `ops` 字段，同时把 `offset`、`len` 置 0。此时 page_cache buffer 仍指向文件页缓存页，但 `ops->can_merge` 已为真，且 `offset+chars <= PAGE_SIZE`。
- **合并写落点**：`pipe_write` 的合并分支执行 `copy_page_from_iter(buf->page, buf->offset + buf->len, chars, from)`；`offset/len=0` 保证从文件页偏移 0 开始写，且在页内不跨页。页指针没有变，写入直接落在只读文件的页缓存上，不需要该文件的写权限。
- **为什么不伪造整张 ops 表**：伪造 `pipe_buf_operations` 需要能在内核可读地址写出一张表（或内核 text/rodata 写）；直接复用泄露到的真实 `anon_pipe_buf_ops` 只改一个指针，既满足判断又避免额外地址与表结构，是最小改动。
- **易失性**：与经典 Dirty Pipe 一样，合并写只改页缓存、不调用 `set_page_dirty()`，`sync` 不回写；`drop_caches` 或重启后文件恢复原样，必须在缓存仍有效时执行被改写的文件。

## 触发条件

- 目标内核的 `pipe_write` 合并判断是 ops 相关（`ops->can_merge` 或 `ops == &anon_pipe_buf_ops`），经典 flags 手法失效。
- 持有可重叠/读写 `pipe_buffer` 数组的 UAF 或任意读写原语（例如挑战驱动 `add/del` 释放对象后仍可读写，分配大小与 pipe_buffer 数组所在的 kmalloc 桶匹配）。
- 能创建管道并对目标只读文件做 `splice`（文件可读、页缓存页可挂接）。
- 已知目标内核 `pipe_buffer`/`pipe_buf_operations` 布局与偏移（可按 BTF/pahole/源码确认）。
- 被覆写的文件能在此后以更高权限执行（如 root 关机时调用的 `/sbin/poweroff`），且页缓存未被丢弃。

## 利用步骤

1. 批量创建管道：每条管道 `write()` 8 字节（留下 `anon_pipe_buf_ops` 的可合并 buffer），再 `splice(target_fd, ..., pipe_w, 1, 0)` 追加一个指向目标只读文件页缓存的 buffer。
2. 触发/利用 UAF，让释放的堆块被重新分配为某条管道的 `pipe_buffer` 数组；用任意读 dump 该数组，按 40 字节步长定位相邻的 `[anon buffer][spliced buffer]`，从 anon buffer 的 +0x10 读出 `anon_pipe_buf_ops` 地址。
3. 用任意写修改 spliced buffer：`offset=0`、`len=0`、`ops=anon_pipe_buf_ops`（不动 `page`，也不动 `flags/private`）。
4. 向所有管道 `write()` 目标载荷（如读取 `/flag` 的最小 ELF 或 shellcode）；命中被改 buffer 的管道会把数据合写入目标文件页缓存偏移 0。
5. 回收/关闭管道前重新读取目标文件验证内容已被覆盖；随后执行被覆写的特权文件（如退出触发 `/sbin/poweroff`）让载荷以 root 运行，读取 flag 或反弹 shell。
6. 注意只改页缓存：不要 `sync`/`drop_caches`，也不要重启，除非已确认执行完毕。

## PoC

```c
struct pipe_buffer {            /* 64-bit, 40 bytes */
    void *page;                 /* +0x00 文件页缓存页 */
    unsigned int offset;        /* +0x08 置 0 */
    unsigned int len;           /* +0x0c 置 0 */
    const void *ops;            /* +0x10 改为 anon_pipe_buf_ops */
    unsigned int flags;         /* +0x18 */
    unsigned long private;      /* +0x20 */
};

/* 1) 造 [anon buffer][spliced buffer] 相邻数组 */
pipe(p);
write(p[1], "AAAAAAAA", 8);                 /* anon buffer, ops=&anon_pipe_buf_ops */
splice(target_fd, &off_in, p[1], NULL, 1, 0); /* page_cache buffer, 不可合并 */

/* 2) 用 UAF/任意读拿到重叠的 pipe_buffer 数组 */
unsigned char buf[0x100];
arb_read(buf, 0x100);
void *anon_ops = *(void **)(buf + 0x10);    /* 第一个 buffer 的 ops */

/* 3) 用任意写改第二个 buffer：offset=len=0，ops=anon_ops */
size_t *pb = (size_t *)(buf + 0x28);        /* 第二个 pipe_buffer */
*(unsigned int *)((char *)pb + 0x08) = 0;   /* offset */
*(unsigned int *)((char *)pb + 0x0c) = 0;   /* len */
*(void **)((char *)pb + 0x10) = anon_ops;   /* ops -> can_merge=1 */
arb_write(buf, 0x100);

/* 4) 合并写目标文件页缓存 offset 0 */
write(p[1], elf_payload, elf_len);
```

说明：PoC 为按原文 4.9.337 场景（挑战 UAF 对象与 pipe_buffer 数组同桶重叠）整理的方法骨架，`arb_read/arb_write` 由具体漏洞实现替代；未在本环境复跑。原文实测改完 `/sbin/poweroff` 后退出即输出 flag。

## 变体与关联

- **5.4.x 的 ops 比较变体**：判断变为 `buf->ops == &anon_pipe_buf_ops` 时，同样可以复用真实 anon ops 指针通过；若没有任意写，只能改用页级 UAF + `file->f_mode` 覆写路线。
- **经典 flags 路线**：`PIPE_BUF_FLAG_CAN_MERGE` 未清空的原始 Dirty Pipe（CVE-2022-0847），见 `[[binary-pwn-kernel-cve-2022-0847-dirtypipe-manual-exploit-suid-overwrite]]`；易失性见 `[[binary-pwn-kernel-dirtypipe-page-cache-not-dirty-volatile-overwrite]]`。
- **pipe_buffer 数组任意写**：同族思路可把 `pipe_buffer.page/offset/len` 改成自指，升级为任意物理页读写，见 `[[binary-pwn-kernel-self-writing-pipe-arbitrary-rw]]`。
- **无任意写时的替代**：页级 UAF 重分配为 `filp_cachep` slab 改 `file->f_mode`，见 `[[binary-pwn-kernel-page-uaf-victim-object-data-only-lpe]]`。
- 边界：没有 UAF/任意写就无法改 ops；判断中若加入 `ops` 类型白名单/指针完整性校验或页缓存只读保护，路线失效；文件未被执行或页缓存被丢弃则无效果。

## 检测与防御

- 修复根因：消除提供 UAF/任意读写的入口漏洞；`pipe_write` 合并判断改用不复用外部 ops 的显式状态并加强 `pipe_buffer->ops` 合法性校验。
- 检测：进程大量创建管道且每条管道"先 write 再 splice 只读文件"；对同一只读可执行文件反复 `open`/`splice`/`write`；内核层检测 `pipe_buffer->ops` 被改成 `anon_pipe_buf_ops` 而 `page` 指向文件页的异常组合；关键文件（`/sbin/poweroff`、`/etc/passwd`、SUID 程序）页缓存被修改。
- 防御：启用 KASAN/KFENCE 捕捉 UAF；限制 pipe 数量/大小；关键文件页缓存完整性与只读保护；缩短关机脚本等特权执行窗口的可篡改面；监控重启/退出后 flag 读取类行为。
