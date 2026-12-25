---
id: binary-pwn-kernel-freelist-harden-cookie-leak-arbitrary-alloc-modprobe
title: SLAB_FREELIST_HARDENED 下泄露 slab cookie 伪造 freelist 任意分配：控 notebook 结构后改 modprobe_path 提权
type: scenario
domain: binary
path: binary/pwn/kernel
technique: kernel-freelist-harden-cookie-leak-arb-alloc-modprobe
tags:
- pwn
- kernel
- slub
- freelist-hardened
- arbitrary-write
- modprobe-path
- ctf
- uaf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V900
  verified_at: '2026-11-17T10:38:04+08:00'
  notes: 已对照原文 exp4（X1cT34m 解法）逐条核对：0x60 双块 A/B、gift 读地址、free(B)后 free(A) 得 freelist A→B、重分配后读 A 首8字节=cookie^A^B、uffd 缺页释放 A 后写 cookie^A^(notebook-0x10) 伪造 next、name 在 notebook 前 0x10 处写 cookie^(notebook-0x10)^0 使链合法、两次 0x60 分配控 notebook 结构、任意读写泄漏内核基址并改 modprobe_path，均与原文一致；freelist 编码公式与原文引用源码 freelist_ptr() 的 ptr ^ s->random ^ ptr_addr 一致。原文明确 kmalloc/krealloc 解链差异未查明且未附 exp4 完整代码，confidence medium/未复跑 处理正确。与既有未开 HARDENED 的 SLUB 投毒卡为不同环境与 PoC（需 cookie 泄露），非同链。未给内核版本，不设 affected_versions。
url: /docs/binary/pwn/kernel/binary-pwn-kernel-freelist-harden-cookie-leak-arbitrary-alloc-modprobe/
draft: false
kb_aliases:
- freelist harden cookie 泄露
- slab_cookie 计算
- 伪造 freelist 任意地址分配
- notebook 任意读写
- modprobe_path 提权
- kmalloc vs krealloc 差异
---

## 一句话结论

开启 `CONFIG_SLAB_FREELIST_HARDENED` 时，SLUB 的空闲指针以 `next ^ s->random ^ free_ptr_addr` 编码存放。若能读写一个被释放的 chunk（UAF），先按「free A → free B → 重新分配 B、A」读出 A 首 8 字节得到 `cookie ^ A_addr ^ B_addr` 从而泄露 cookie，再用缺页竞态在释放后向 A 写入 `cookie ^ A_addr ^ (notebook_addr-0x10)` 伪造 freelist；配合在 `notebook-0x10` 前布置合法链值，即可让下一次分配返回 notebook 附近地址，把 `notebook->note` 改成任意地址，获得任意读写并用 `modprobe_path` 提权。

## 原理

- **freelist pointer 编码**：启用 `CONFIG_SLAB_FREELIST_HARDENED` 后，`freelist_ptr()` 返回 `ptr ^ s->random ^ ptr_addr`，其中 `ptr` 是下一个空闲对象地址、`s->random` 是每 cache 随机 cookie、`ptr_addr` 是存放该指针的内存地址。直接像 fastbin 那样写目标地址不再可行，必须先拿到 cookie 并按公式构造。
- **cookie 泄露**：分配两个同尺寸对象 A、B（原文 0x60），先 `free(B)` 再 `free(A)`，此时 freelist 为 `A → B`。重新分配 A、B（确认拿回同两个地址）后读 A 的前 8 字节，其内容就是 `B ^ random ^ A_addr`；由于 A、B 地址可由模块的 `gift` 读出，即可反推 `random = leaked ^ A_addr ^ B_addr`。
- **竞态写已释放 chunk**：利用 `mynote_write` 中 `copy_from_user` 缺页，在 uffd handler 里释放 A；线程恢复后仍会向已释放的 A 写入攻击者数据，从而改写 A 的 freelist next 为 `cookie ^ A_addr ^ (notebook_addr-0x10)`（按存放位置 A_addr 计算编码）。
- **假链合法性**：单步伪造后 freelist 指向 `notebook_addr-0x10`，但该地址前 8 字节并不是合法编码的 next 指针。原文利用 `name` 位于 bss 上 `notebook` 之前的位置关系，把 `notebook_addr-0x10` 处写成 `cookie ^ (notebook_addr-0x10) ^ 0`，使链 `A → notebook_addr-0x10 → 0` 合法。
- **控制 notebook**：随后按 0x60 分配两次（一次拿 A、一次拿 `notebook_addr-0x10`），内核写入该对象的字段即覆盖 `notebook` 结构（note 指针与 size），于是模块的 `mynote_read/write` 可对任意内核地址读写。
- **提权**：模块中存在调用内核函数的位置，可通过计算相对跳转偏移泄露内核基址；随后用任意写把 `modprobe_path` 改成攻击者控制的路径（如 `/tmp/x`），再触发未知格式执行，内核以 root 运行该脚本，完成提权。
- **未解差异**：原文最后提到同样构造下把「最后申请 notebook_addr-0x10 的 add」换成 `edit` 时无法从 freelist 解链，`kmalloc` 与 `krealloc` 行为差异未查到原因；实战需按目标分配路径实测。

## 触发条件

- 内核启用 `CONFIG_SLAB_FREELIST_HARDENED`（以及常规 KASLR 等），存在可读地址、可 UAF 读写的模块原语（原文 notebook.ko 的 gift/mynote_write + 缺页竞态）。
- 攻击者能分配/释放多个同尺寸对象并读回内容（泄露 A/B 地址与编码后的 next）。
- 能稳定在释放后继续写入（userfaultfd 或硬竞争命中窗口）。
- `name`/`notebook` 等目标结构在 bss 的相对位置已知；目标内核的 `modprobe_path` 偏移可算。

## 利用步骤

1. 用 `add` 分配两个 0x60 块 A、B，通过 `gift` 读出二者地址。
2. `free(B)`、`free(A)`，再重新 `add` 两块并确认拿回 A、B；读 A 前 8 字节得到 `cookie ^ A ^ B`，反推 cookie。
3. 触发 `mynote_write` 的 `copy_from_user` 缺页，在 uffd handler 中 `free(A)`；恢复执行后向 A 写入 8 字节 `cookie ^ A ^ (notebook_addr-0x10)`，把 freelist 指向 notebook 前 0x10。
4. 在 `notebook_addr-0x10` 处布置合法 next 值 `cookie ^ (notebook_addr-0x10) ^ 0`（利用 name 字段或其它可写 bss 布局）。
5. 连续两次 0x60 分配：第一次取回 A，第二次从 `notebook_addr-0x10` 分配；内核对该对象写入的数据覆盖 `notebook` 的 note/size 字段。
6. 通过 `mynote_read/mynote_write` 对任意内核地址读写，定位模块中调用内核函数的代码泄露内核基址。
7. 把 `modprobe_path` 改为 `/tmp/x`，写一个由 root 执行的脚本（如复制 flag/起 shell），触发未知格式执行，读取结果。
8. 恢复被改的 freelist/结构，避免系统崩溃。

## PoC

```c
// 泄露 cookie
add(fd, 0, 0x60, a); add(fd, 1, 0x60, b);
gift(fd, buf); u64 A = ..., B = ...;          // 读回 A/B 地址
del(fd, 1); del(fd, 0);                        // freelist: A -> B
add(fd, 0, 0x60, a); add(fd, 1, 0x60, b);      // 拿回 A/B
read(fd, tmp, 0);                              // tmp[0..7] = B ^ cookie ^ A
u64 cookie = leaked ^ A ^ B;

// 缺页竞态中释放 A，恢复后写伪造 next
u64 fake_next = cookie ^ A ^ (notebook_addr - 0x10);
write(fd, &fake_next, 0);                      // 覆盖已释放 A 的 freelist next
// notebook_addr-0x10 处写 cookie ^ (notebook_addr-0x10) ^ 0
// 两次 0x60 分配 -> notebook 结构被控 -> 任意读写 -> 改 modprobe_path
```

说明：原文 exp4 描述完整步骤并给出关键公式，但未附完整 exp 代码；`kmalloc` 与 `krealloc` 在最后一步的行为差异作者未查明，故本卡 confidence medium、未复跑。

## 变体与关联

- 未开启 FREELIST_HARDENED 的经典 freelist 投毒见 [[binary-pwn-kernel-slub-freelist-poisoning-arbitrary-alloc-kaslr-leak]]（同思路但无需 cookie，该卡已在变体中注明 HARDENED 需先泄 cookie）。
- 同一模块的 tty_struct 虚表劫持 ROP 路线见 [[binary-pwn-kernel-notebook-noteedit-uffd-race-tty-vtable-rop]]。
- userfaultfd 稳定缺页竞态见 [[binary-pwn-kernel-fuse-callback-race-stabilization]]（FUSE 替代方案）。
- 边界：cookie 依赖 cache 随机数与目标地址；bss 布局/`modprobe_path` 偏移随内核版本变化；`CONFIG_STATIC_USERMODEHELPER` 会禁用 modprobe_path；分配路径差异（kmalloc/krealloc）可能导致解链失败。

## 检测与防御

- 检测：异常的 SLUB freelist 破坏/分配返回非预期地址；`modprobe_path` 被改写与未知格式执行（内核审计、`CONFIG_STATIC_USERMODEHELPER` 日志）。
- 防御：启用 `CONFIG_SLAB_FREELIST_HARDENED`、KASLR、`CONFIG_STATIC_USERMODEHELPER`、SMEP/SMAP/KPTI；模块避免在 UAF 窗口内可写已释放对象。
- 加固：限制 userfaultfd 与设备访问；定期审计内核模块的 copy_from_user/锁使用；对 bss 中关键结构做只读/随机化。
