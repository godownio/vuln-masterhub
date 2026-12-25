---
id: binary-pwn-kernel-krazynote-edit-race-overflow-modprobe
title: KrazyNote：Edit 的 copy_from_user 缺页窗口改 note 长度造堆溢出，泄漏 key/module/page_offset/kernel_base 后改 modprobe_path
type: scenario
domain: binary
path: binary/pwn/kernel
technique: krazynote-edit-race-overflow-modprobe
tags:
- pwn
- kernel
- ctf
- race-condition
- heap-overflow
- userfaultfd
- page-offset-base
- modprobe-path
- arbitrary-rw
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V919
  verified_at: '2026-11-17T18:50:45+08:00'
  notes: 已对照原文全文（0 图）与 exp 核对：note 结构/contentPtr=&content-page_offset_base、key 异或、Edit copy_from_user 缺页窗口内 delete+两次 New 使 note[1] 结构落入 note[0] buf 并改 length=0xf0、key→contentPtr→page_offset_base_offset→page_offset_base→copy_from_user→kernel_base→modprobe_path 泄露链与 0x2568/0x1fa/0x1fe/0x6d/0x71 偏移均与原文一致；modprobe_path 覆写与未知格式文件触发与 exp 一致。仅修正泄漏链第 5 步措辞（读出的是 call rel32、加 0x71 得到内核 copy_from_user 地址）。dedup 相对 notebook 卡为 related 非同链，dup-scan 未涉及。未复跑 exp，偏移与模块/内核版本绑定。
url: /docs/binary/pwn/kernel/binary-pwn-kernel-krazynote-edit-race-overflow-modprobe/
draft: false
kb_aliases:
- KrazyNote
- note edit copy_from_user race
- page_offset_base 泄露
- modprobe_path 提权
- 加密 note 堆溢出
---

## 一句话结论

KrazyNote 的 note 模块把用户数据与 note 的 key 异或后存到 `contentPtr + page_offset_base` 指向的别名页，且 Edit 在无锁情况下 `copy_from_user`。利用 userfaultfd 让 Edit 的拷贝缺页睡眠，在 handler 里 `delete` 后连续两次 `New`，使 note[1] 结构体恰好落在 note[0] 的 buf 区域，再把 note[1].length 改成 0xf0/0xff 得到堆溢出；随后依次泄漏 key、note[2] 的 contentPtr（推出 module base 偏移）、模块内 `page_offset_base` 偏移与内核 `copy_from_user` 地址（推出 page_offset_base 与 kernel_base），最终把 `contentPtr` 改成 `modprobe_path-page_offset_base` 覆写 modprobe_path，触发未知格式文件执行 root 脚本读 flag。

## 原理

- **note 结构与寻址**：`struct note { unsigned long key; unsigned char length; void *contentPtr; char content[]; }`；`contentPtr = &content - page_offset_base`。Show/Edit 用 `contentPtr + page_offset_base` 还原内核直接映射地址，因此谁控制 contentPtr 谁就获得任意地址读写（前提是知道 page_offset_base）。
- **加密**：内容按 8 字节与 `note->key` 异或；初始 key 为 `current_task` 某字段值，可控但未知。Show 时先解密再 `copy_to_user`。
- **竞态根因**：Edit 在 `unlocked_ioctl` 中先 `copy_from_user(encbuf, user_buf, note_length)` 再写 `contentArr`，没有锁；拷贝可能缺页睡眠，窗口内其他操作可改变堆布局。
- **堆溢出构造**：先 `New(0x10)` 创建 note[0]，此时内存为「note[0] 结构 + 0x10 buf」。Edit(0, fault_page, 0x10) 在拷贝时缺页挂起，handler 中 `Delete()` 清空全部 note 与 bufptr，再 `New(0)` 两次：new_note[0] 占用原 note[0] 位置，note[1] 结构体恰好落在原 note[0] 的 buf 区域。handler 把 buffer[8] 设为 0xf0 并通过 `UFFDIO_COPY` 放行，主线程继续把用户数据写入 note[0].buf，即覆盖 note[1] 的 length（以及后续字段），形成可读写越界。
- **泄漏链**：
  1. `Show(1)` 读出 note[1] 原始内容（0）与 key 异或结果，得到 key；
  2. `New(0)` 再建 note[2]，`Show(1)` 越界读出 note[2] 的 contentPtr（异或 key 后还原），减模块数据偏移 0x2568 得 `module_base_off`；
  3. 用 note[1] 的伪造内容把 note[2].contentPtr 改为 `module_base_off+0x1fa`，Show(2) 读出模块代码中 `mov r12, cs:page_offset_base` 指令后的 4 字节偏移（如 0xf9881aa2），算出模块内 `page_offset_base` 地址（+0x1fe）；
  4. 改 note[2].contentPtr 指向该地址，Show(2) 读出 page_offset_base；
  5. 改 contentPtr 指向 `module_base_off+0x6d`（call `_copy_from_user` 的 rel32 处），读出相对偏移并加 0x71 得内核 copy_from_user 地址（call 目标 = 下一条指令地址 0x71 + rel32；module_base = module_base_off + page_offset_base），减静态偏移得 kernel_base；
  6. `modprobe_path = kernel_base + 静态偏移`。
- **提权**：把 note[2].contentPtr 改为 `modprobe_path - page_offset_base`，Edit(2) 写入 `/home/note/getflag.sh`；预先创建该脚本（`cp /flag ...; chmod 777`）和未知格式文件 `\xff\xff\xff\xff`，执行该文件触发内核 modprobe 以 root 运行脚本。

## 触发条件

- 内核模块提供 note 的 new/edit/show/delete ioctl，Edit 无锁 `copy_from_user` 且长度/内容可控（KrazyNote 类实现）；
- 可创建 userfaultfd（或能硬竞争命中窗口）；
- 模块数据/代码的相对偏移、内核 `copy_from_user` 与 `modprobe_path` 偏移可由 vmlinux 或版本信息获得；
- 可写 modprobe_path（内核 `CONFIG_STATIC_USERMODEHELPER` 未开启/被绕过），可创建并执行未知格式文件。

## 利用步骤

1. `New(buffer, 0x10)` 建 note[0]；注册 userfaultfd 并把触发页注册为监视区。
2. `Edit(0, fault_page, 0x10)` → 内核 `copy_from_user` 缺页睡眠 → handler 执行 `Delete(); New(0); New(0);`，buffer[8]=0xf0，`UFFDIO_COPY` 放行 → note[1] 的 length 被覆盖。
3. `Show(1)` 读 key；`New(0)` 建 note[2] 后 `Show(1)` 越界读 note[2].contentPtr，减 0x2568 得 module_base_off。
4. 用 Edit(1) 伪造 note[2] 的 contentPtr，按上文顺序泄漏 page_offset_base 与 kernel_base，计算 modprobe_path。
5. 把 contentPtr 指向 modprobe_path 并 Edit(2) 写入脚本路径；执行恶意格式文件触发 modprobe，root 脚本把 flag 复制到可读位置。

## PoC

```c
// handler：delete + 两次 New 让 note[1] 落在 note[0].buf 上
Delete();
New(buffer, 0);     // note[0]
New(buffer, 0);     // note[1] 结构体进入 note[0] 的 buf 区
buffer[8] = 0xf0;   // 覆盖 note[1].length
ioctl(uffd, UFFDIO_COPY, &uc);   // 放行主线程 copy_from_user
```

```c
// 泄漏与任意写：伪造 note[1] 控制 note[2].contentPtr
size_t key = *(size_t*)buffer;                     // Show(1)
size_t note2ContPtr = *(size_t*)(buffer+0x10)^key;
size_t module_base_off = note2ContPtr - 0x2568;

fake_note[0] = key^0; fake_note[1] = 4^key;
fake_note[2] = (module_base_off+0x1fa)^key;        // 读 page_offset_base 指令
Edit(1, fake_note, 0x18);
Show(2, &page_offset_base_offset);

// ... 同法泄漏 page_offset_base、copy_from_user → kernel_base → modprobe_path
fake_note[2] = (modprobe_path - page_offset_base) ^ key;
Edit(1, fake_note, 0x18);
Edit(2, "/home/note/getflag.sh\0", 0x50);
system("/home/note/ll");    // 未知格式文件触发 modprobe
```

## 变体与关联

- 竞态稳定化通用机制见 `binary-pwn-kernel-userfaultfd-page-fault-race-stabilization`；相似的 note/copy_from_user 竞态但落 tty 虚表的链见 `binary-pwn-kernel-notebook-noteedit-uffd-race-tty-vtable-rop`（该题是 krealloc 换块 UAF，本题是改 length 堆溢出，注意区分）。
- 任意地址读写后也可改 cred 结构体提权（无需 kernel_base，只需 page_offset_base；文章特别指出这一点）。
- modprobe_path 触发与检测见 `binary-pwn-kernel-cve-2022-0185-fsconfig-legacy-param-underflow-msg-msg-modprobe` 等卡。
- 边界：`CONFIG_STATIC_USERMODEHELPER`、只读 modprobe_path、无 usermodehelper 时失效；uffd 被禁需硬竞争。

## 检测与防御

- 检测：note 类 ioctl 的高频 Edit 并发与 userfaultfd 缺页事件；异常修改模块数据区 contentPtr；`modprobe_path` 被改写（`/proc/sys/kernel/modprobe` 内容变化）；执行未知格式文件触发内核 usermodehelper。
- 防御：Edit 拷贝前对长度与目标状态做锁保护，不允许释放后复用；开启 `vm.unprivileged_userfaultfd=0` 与 seccomp；开启 `CONFIG_STATIC_USERMODEHELPER`；监控 modprobe_path 完整性。
- 说明：本卡为 CTF 赛题链整理，exp 未在本文复跑；0x2568、0x1fa、0x6d、0x71 等偏移与具体模块/内核版本绑定。
