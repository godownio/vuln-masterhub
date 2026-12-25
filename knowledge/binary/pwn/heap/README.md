# 堆利用

## 这层是什么

glibc 堆、UAF、double free、House of 系列。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [0x18 元数据头隔离的 UAF largebin 菜单题全链：largebin 链写泄堆 → 伪造 largebin 块 unlink 泄 libc → fastbin 改 top 打 free_hook](binary-pwn-heap-uaf-largebin-header-barrier-description-leak-top-freehook.md) | verified | high | 2026-12-14 |
| [16 位 guest 虚拟机堆分配器地址回绕：top 到 0xa000 再分配 0x1000 时地址溢出 16 位使 chunk 基址归零、覆写 guest 代码改 free 逻辑制造宿主 UAF，再借 unsorted bin 泄 libc 与 house of orange 拿 system](binary-pwn-heap-16bit-guest-heap-top-wrap-zero-guest-code-uaf-house-of-orange.md) | verified | medium | 2026-12-21 |
| [32 位 glibc 堆题无泄露绕过 PIE：超大堆喷覆盖固定地址，用自减探针反推 heap 基址](binary-pwn-heap-spray-fixed-address-probe-heap-base.md) | verified | medium | 2026-12-14 |
| [__free_hook 接 setcontext+61：bridge gadget 把 rdi 转 rdx，read 自覆写堆栈后 ORW](binary-pwn-heap-freehook-setcontext61-bridge-orw.md) | verified | medium | 2026-11-05 |
| [__free_hook 接 svcudp_reply+22：三级解引用 [rdi+0x48]→[rbp+0x18]→[rax+0x28] 取 leave;ret 栈迁移 ORW](binary-pwn-heap-freehook-svcudp-reply-leave-ret-stack-pivot-orw.md) | verified | high | 2026-12-13 |
| [_IO_wfile_jumps 被程序清零后的 House of Apple2：改用 _IO_wfile_jumps_mmap/_maybe_mmap 跳表，大块 UAF + largebin 泄密后 mprotect + openat2 ORW](binary-pwn-heap-wfile-jumps-wiped-mmap-vtable-apple2-openat2-orw.md) | verified | high | 2026-12-13 |
| [abs(INT_MIN) 长度校验绕过堆溢出：BSS 伪造 chunk 投毒 tcache 劫持 GOT](binary-pwn-heap-abs-intmin-length-bypass-bss-fake-chunk-tcache-got.md) | verified | high | 2026-11-05 |
| [add 次数受限时 fastbin dup 改 BSS 指针数组自清空：预置 0x31 size 让两次小分配清空整表重获配额](binary-pwn-heap-fastbin-dup-bss-pointer-list-self-clear-quota-bypass.md) | verified | medium | 2026-12-14 |
| [AES 自实现加密堆题：长度不整除 16 时明文直写 + safe_malloc 限制在 0x1000 内封死 tcache，改走低字节毒化篡改 key → unlink 改 Booklist 指针 → environ 泄栈 → 短 ROP gets 二次溢出 ORW](binary-pwn-heap-aes-key-tcache-poison-unlink-booklist-environ-rop.md) | draft | high | 2026-11-09 |
| [Android jemalloc 'new' 分配器机制与利用面（前置知识）：arena/extent/slab/bin/tcache 结构与堆风水要点](binary-pwn-heap-android-jemalloc-new-allocator-internals.md) | verified | medium | 2026-11-13 |
| [Android Scudo 分配器防御机制与利用面（前置知识）：Block 头/CRC16 校验、Android 关闭 quarantine 的 UAF 复用、double-free 重分配绕过与 TransferBatch 洗牌边界](binary-pwn-heap-android-scudo-allocator-defense-internals.md) | verified | medium | 2026-11-13 |
| [Arbitrary Alloc：UAF 改写 fastbin fd 指向 BSS 假块（size=0x7f），单次 free 也能实现任意地址分配并改 GOT](binary-pwn-heap-fastbin-fd-fake-chunk-bss-arbitrary-alloc.md) | verified | high | 2026-11-10 |
| [AWDP encoder：RLE decode 小结果分支不更新 st.ptr 留悬垂指针，≤16 字节上传写穿悬垂 chunk 覆写 tcache fd，double free 后打 __free_hook](binary-pwn-heap-encoder-rle-decode-stale-ptr-small-upload-uaf-tcache-freehook.md) | verified | medium | 2026-12-10 |
| [blindless：Brainfuck 解释器指令集转换为相对任意写，借 mmap 大块邻近 libc 爆破 exit_hook（system + _dl_load_lock）](binary-pwn-heap-blindless-brainfuck-relative-write-exit-hook-bruteforce.md) | verified | medium | 2026-11-13 |
| [C++ HTTP 待办服务的 PUT 偏移量用有符号比较：负偏移绕过边界检查形成向后任意写，改 content 指针拿任意读写，leak heap/libc/stack 后覆写栈返回地址 ROP](binary-pwn-heap-cpp-http-todo-negative-offset-backward-write-arbitrary-rw-rop.md) | verified | medium | 2026-11-08 |
| [C++ vector<deque<Animal>> 编辑长度不校验：堆溢出伪造相邻 Animal 内容指针，environ 泄露栈后改写 main 返回地址 one_gadget](binary-pwn-heap-cpp-animal-edit-size-mismatch-environ-onegadget.md) | verified | medium | 2026-11-06 |
| [C++ 堆对象虚表指针堆溢出劫持：把 vptr 覆盖为 name 缓冲区中的伪虚表地址，虚调用直跳 shellcode](binary-pwn-heap-cpp-vtable-pointer-overflow-fake-vtable-shellcode.md) | verified | high | 2026-12-18 |
| [C++ 插件 STB_GNU_UNIQUE 单例 + dlclose：atexit 析构别家 .so 中的 static 单例，vector 数据指针未清空导致函数指针 UAF](binary-pwn-heap-cpp-stb-gnu-unique-dlclose-atexit-singleton-uaf.md) | verified | medium | 2026-11-14 |
| [C++ 数组对象 vtable 低 2 字节覆写类型混淆（abs(INT_MIN) 索引按 -8 越界写）：StringArray vtable 改成 IntArray，元素读写语义错位实现任意读/写 → 泄 libc/environ → ROP execve](binary-pwn-heap-cpp-abs-intmin-vtable-2byte-swap-type-confusion-arbitrary-rw.md) | verified | medium | 2026-12-16 |
| [calloc 堆题：改相邻 chunk size 造重叠泄露 libc，tcache poisoning 覆写 __malloc_hook/__realloc_hook 并用 realloc+3 调栈帧打 one_gadget](binary-pwn-heap-calloc-tcache-overlap-realloc-hook-onegadget.md) | verified | low | 2026-11-06 |
| [calloc 遇 IS_MMAPPED 跳过清零：空闲 unsorted chunk 残留 main_arena 指针经 printf 泄露 libc](binary-pwn-heap-calloc-is-mmapped-skip-memset-unsortedbin-leak.md) | verified | high | 2026-11-14 |
| [calloc-only 堆题的 Tcache Stashing Unlink：free 保持 tcache 非满 + unsorted 分割造 smallbin，把 main_arena 写进 BSS 读长度变量后栈溢出 ORW](binary-pwn-heap-tcache-stashing-calloc-only-bss-size-stack-overflow.md) | verified | medium | 2026-12-13 |
| [cardmaster 的另一条利用路线：realloc(card_len=0) UAF 泄露堆地址，按固定偏移定位 manager->func 并用 tcache 投毒改写成 one_gadget，菜单 get 触发](binary-pwn-heap-cardmaster-heap-leak-func-pointer-onegadget.md) | verified | high | 2026-12-13 |
| [CGI VPN 配置堆溢出：strcpy 跨字段覆盖 custom_ptr 后任意写劫持 apply_cb](binary-pwn-heap-cgi-vpn-strcpy-custom-ptr-callback-hijack.md) | verified | high | 2026-11-05 |
| [Chunk Extend：堆溢出改相邻 chunk size 扩大 free 范围制造 overlapping，泄露 libc 后接 fastbin attack 打 __malloc_hook（glibc 2.23）](binary-pwn-heap-chunk-extend-size-overlap-unsorted-leak-fastbin-malloc-hook.md) | verified | high | 2026-11-09 |
| [CISCIN2025 半决 break：protobuf 堆题 edit 溢出改 size 造 tcache/unsorted 重叠，泄 safe-linking key 后毒化 environ 与栈写 ORW](binary-pwn-heap-protobuf-edit-overflow-tcache-unsorted-safelink-environ-stack-orw.md) | verified | medium | 2026-12-10 |
| [cJSON \u 堆溢出全链：数组喷堆绕过 WAF + House of Orange 造 fastbin，改 protobuf 数据段函数指针 ROP](binary-pwn-heap-cjson-unicode-overflow-house-of-orange-fastbin-protobuf-rop.md) | verified | high | 2026-11-12 |
| [cJSON parse_string 的 \u 转义越界：长度按字符算、写入按字节走，形成长度双算不一致的受控堆溢出](binary-pwn-heap-cjson-parse-string-unicode-escape-unbounded-overflow.md) | verified | medium | 2026-11-08 |
| [CREATE 失败路径先写全局槽再 free：稳定 stale slot 制造 UAF 读写](binary-pwn-heap-stale-slot-create-failure-uaf.md) | verified | high | 2026-11-05 |
| [delete 压缩指针数组不清末槽：glibc 2.23 fastbin dup 打 GOT/environ/栈](binary-pwn-heap-delete-compaction-stale-slot-fastbin-dup.md) | verified | high | 2026-11-05 |
| [digtal_bomb：猜数范围逻辑绕过进入堆菜单，off-by-null + House of Einherjar 造重叠泄露 libc，tcache 投毒 strlen GOT 打 one_gadget](binary-pwn-heap-digtal-bomb-offby-null-einherjar-tcache-strlen-got-onegadget.md) | verified | medium | 2026-11-07 |
| [double free 触发 malloc_printerr 间接触发 __malloc_hook：写完 one_gadget 后无需再发起 malloc，连续 free 同一块即 getshell](binary-pwn-heap-double-free-malloc-printerr-trigger-malloc-hook.md) | verified | medium | 2026-12-14 |
| [easy_heap：无 del 用 house_of_orange 将 top chunk 送入 fastbin，edit 溢出改 fd 分配到 fake_chunk，改 puts GOT 泄 libc + one_gadget](binary-pwn-heap-house-of-orange-fastbin-got-onegadget.md) | verified | medium | 2026-11-08 |
| [Exim CVE-2018-6789：b64decode 单字节堆溢出损坏 chunk size 造 storeblock UAF，重占 ACL 存储块覆写 acl_smtp_mail 经 ${run} 执行命令](binary-pwn-heap-exim-b64-offbyone-storeblock-uaf-acl-rce.md) | verified | medium | 2026-11-14 |
| [Exim CVE-2019-15846：SNI 末尾反斜杠使 string_unprinting 越界写，覆写堆中 message ID 成路径穿越串借消息日志写入 /etc/passwd 添加用户](binary-pwn-heap-exim-string-unprinting-backslash-msgid-log-passwd.md) | verified | medium | 2026-11-14 |
| [exit 清理时 _IO_unbuffer_all 的 setbuf 槽劫持：stdout vtable 部分覆写 + onegadget](binary-pwn-heap-exit-unbuffer-setbuf-vtable-onegadget.md) | verified | medium | 2026-12-14 |
| [fastbin + small bin 不改 prev_inuse 位完成 overlapping：借 small bin chunk 天然 prev_size=0 绕过合并检查](binary-pwn-heap-fastbin-smallbin-prev-inuse-free-overlapping.md) | verified | high | 2026-11-08 |
| [fastbin attack 第三种 0x7f size 来源：std* 结构体（stdin）里 libc 指针的高位字节与相邻 0x0 字段拼出 p64(0x7f)，fd 指向该位置后两次分配即可在 stdin 结构体附近拿到分配](binary-pwn-heap-fastbin-attack-stdio-stdin-0x7f-size.md) | verified | medium | 2026-12-21 |
| [Fastbin Double Free A→B→A 循环链 + fd 改写指向 BSS 假块：连续 malloc 从同一链表取出同一 chunk 直到返回全局地址](binary-pwn-heap-fastbin-dup-bss-chunk-arbitrary-alloc.md) | verified | high | 2026-11-14 |
| [fastbin fd 指入 main_arena 伪造 0x61 块，改写 arena->top 让下一次 malloc 落到 __malloc_hook](binary-pwn-heap-mainarena-fake-fastbin-topchunk-malloc-hook.md) | verified | medium | 2026-11-22 |
| [fastbin_dup_consolidate 双重分配：free 后 malloc(0x400) 触发 malloc_consolidate 把 fastbin 块归入 small bin，再次 free 同一块通过 fasttop 检查，同一 chunk 同时挂在 fastbin 与 smallbin，两次 malloc 返回同一地址](binary-pwn-heap-fastbin-dup-consolidate-malloc-consolidate-smallbin-double-alloc.md) | verified | high | 2026-12-20 |
| [FFmpeg CVE-2016-10191 RTMP 堆溢出利用：同 CSID chunk 前后 size 不一致溢写 RTMPPacket 数组，伪造 data 指针任意写 GOT(realloc)=mov rsp,rax 栈迁移到堆上 mprotect+shellcode](binary-pwn-heap-ffmpeg-rtmp-chunk-size-mismatch-rtmppacket-got-pivot-rop.md) | verified | medium | 2026-12-22 |
| [Forth 解释器 forget 未检查引用计数：tcache 复用伪造 word_t 调 dosys](binary-pwn-forth-dictionary-uaf-tcache-fake-word.md) | verified | high | 2026-11-06 |
| [FortiGate SSL VPN CVE-2018-13383：认证后 WebVPN JS 缓冲 0x2000 堆溢出伪造相邻 struct SSL 函数表，栈迁移 ROP 调 system 反弹 shell](binary-pwn-heap-fortigate-cve-2018-13383-webvpn-jsbuffer-ssl-struct-rop.md) | verified | high | 2026-12-15 |
| [free 只清标志不清指针的 double free：tcache dup 伪造 .bss 分配泄 stdout 拷贝重定位指针，投毒 __malloc_hook 写 one_gadget](binary-pwn-heap-tcache-dup-bss-stdout-copyreloc-leak-malloc-hook-onegadget.md) | verified | medium | 2026-12-14 |
| [free 次数被写死 10 次、且没有 edit 的 UAF 堆题：7 次 free 填满 tcache 后余下 3 次构造 A→B→A fastbin dup，按 safe-linking 编码把 0x50 块分配到 libc 的 strtok GOT，借其 rdi 可控改写成 system](binary-pwn-heap-10-free-quota-fastbin-dup-strtok-got-system.md) | verified | high | 2026-11-09 |
| [FUSE CoW 引用计数 UAF：异常 offset 让旧数据块 refcount 减一但指针未换，伪造 metadata 任意读写并劫持 fuse_operations](binary-pwn-heap-fuse-cow-refcount-uaf-fuse-operations-hijack.md) | verified | high | 2026-11-06 |
| [gets 堆溢出改 top chunk size=0xffffffff 的 House of Force：用一次超大申请把 top 抬到 printf@got 附近，下一次 new 的 title 正好写到 printf@got 填堆上 shellcode 地址（NX 关闭）；同时溢出 mail 的 length 字段让 dump 的 fwrite 多打字节泄堆地址](binary-pwn-heap-house-of-force-topchunk-printf-got-heap-shellcode.md) | verified | medium | 2026-12-18 |
| [glibc 2.23 _dl_open_hook 劫持控制流：malloc/free 出错时调用 **_dl_open_hook，借 mov rdi,rax; call [rax+0x20] gadget 转 setcontext 迁栈到堆上 ROP](binary-pwn-heap-dl-open-hook-double-deref-setcontext-pivot.md) | verified | medium | 2026-12-16 |
| [glibc 2.23 fastbin dup 改 main_arena top 指针：把 top 迁到 __free_hook-0xb58，连续分配覆盖 __free_hook=system](binary-pwn-heap-glibc223-top-relocate-freehook-system.md) | verified | high | 2026-12-14 |
| [glibc 2.23 FSOP _IO_str_jumps overflow：buf_end 控 new_size 当 rdi，fp+0xe0 设 setcontext+53 迁栈到 mmap，借 __morecore 邻域做假 ucontext](binary-pwn-heap-io-str-overflow-allocate-buffer-rdi-newsize-setcontext-pivot.md) | verified | medium | 2026-12-16 |
| [glibc 2.23 largebin attack：置 fd_nextsize=NULL 跳过 unlink 的 corrupted double-linked list (not small) 检查，借 bk_nextsize 把 victim 堆地址写入任意地址](binary-pwn-heap-largebin-attack-fd-nextsize-null-skip-unlink-check-arbitrary-write.md) | verified | high | 2026-12-16 |
| [glibc 2.23 off-by-one 改相邻 chunk size 造重叠：覆盖 0x10 元数据块指针为 __free_hook，edit 写 system 后 free 触发](binary-pwn-heap-glibc223-offbyone-size-extend-overlap-metadata-ptr-freehook.md) | verified | high | 2026-11-13 |
| [glibc 2.23 stdout vtable 劫持做 ROP：假虚表只摆被调槽位（vtable=name-0x18 使 [rax+0x38] 指向 gadget），_IO_puts 的 call [rax+0x38] 进 libc gadget「mov rdi,rsp; call [rax+0x20]」调 gets 在栈上写 ROP 链，jz 跳过二次调用后 add rsp,0x30; pop rbx; ret 转入 system("/bin/sh")](binary-pwn-heap-glibc223-stdout-vtable-hijack-libc-gadget-gets-stack-rop.md) | verified | high | 2026-12-21 |
| [glibc 2.23 UAF 堆题：unsorted bin 泄露 libc、fastbin dup 打 __malloc_hook，realloc+6 调栈帧满足 one_gadget](binary-pwn-heap-glibc223-uaf-fastbin-dup-malloc-hook-realloc-onegadget.md) | verified | high | 2026-11-06 |
| [glibc 2.23 unsafe unlink：伪造 chunk 劫持 chunks 数组后 GOT 泄露与 system 覆写](binary-pwn-heap-glibc223-unsafe-unlink-chunks-array-got-system.md) | verified | high | 2026-11-06 |
| [glibc 2.23 仅能申请 0x70/0x30 的 UAF 堆题：fd 投毒到块中改相邻 size 为 0xe1 进 unsorted bin 泄 libc，fastbin dup 打 __malloc_hook 直跳 one_gadget](binary-pwn-heap-glibc223-uaf-fastbin-size-extend-unsorted-leak-malloc-hook.md) | verified | high | 2026-12-15 |
| [glibc 2.23 原地改写 stdout 伪造 vtable：vtable=stdout+0x10 让 xsputn 槽落到 _IO_save_base，_flags 写 /bin/sh 使 puts 变 system('/bin/sh')](binary-pwn-heap-stdout-inplace-vtable-xsputn-save-base-system.md) | verified | medium | 2026-11-13 |
| [glibc 2.23 堆溢出 unsafe unlink：固定 read(0x100) 溢写伪造 0x80 块 fd=buf-0x18/bk=buf-0x10 劫持 buf 数组，unsorted bin 泄 libc 后写 __free_hook=one_gadget](binary-pwn-heap-glibc223-unsafe-unlink-chunks-array-freehook-onegadget.md) | verified | high | 2026-12-19 |
| [glibc 2.23 菜单堆 UAF：delete 不把 table[idx] 置 NULL（count-- 限额），2×0x90 free 进 unsorted bin 后 view 泄 libc+0x3c4b78（main_arena+0x58），再 UAF edit 改写已 free 0x60 块 fd 投毒到 __malloc_hook-0x23，写 one_gadget 0xf1147 后 add(6,512) 触发 malloc 拿 shell](binary-pwn-heap-glibc223-menu-uaf-unsorted-leak-fastbin-fd-poison-malloc-hook-onegadget.md) | verified | medium | 2026-12-20 |
| [glibc 2.23 菜单题 unsorted 泄 libc + fastbin dup 打 __malloc_hook：del 只清 flag 不空指针可重复 free，fd=malloc_hook-0x23 分配覆写 one_gadget 后连续 free 同块由 malloc_printerr 触发钩子](binary-pwn-heap-fastbin-dup-malloc-hook-double-free-printerr-onegadget.md) | verified | high | 2026-12-19 |
| [glibc 2.24 vtable 校验绕过（_IO_str_jumps+0x8）：vtable 错位使 __finish 槽落到 __IO_str_overflow，fclose→_IO_FINISH 经 fp+0xe0 的 _s._allocate_buffer 调 system("/bin/sh")](binary-pwn-heap-io-str-jumps-plus8-fclose-finish-str-overflow-allocate-buffer-system.md) | verified | medium | 2026-12-21 |
| [glibc 2.24 vtable 校验绕过（_IO_wstr_jumps）：vtable 指向段内 _IO_wstr_jumps 使 fclose→__finish 调 _IO_wstr_finish，_wide_data+0x30 非零且 _flags2&8==0 时经 fp+0xe8 的指针调用 one_gadget](binary-pwn-heap-io-wstr-jumps-fclose-finish-wstr-finish-fp-e8-onegadget.md) | verified | medium | 2026-12-21 |
| [glibc 2.24–2.27 vtable 校验绕过：vtable 指向 _IO_str_jumps-0x8，让 _IO_OVERFLOW 槽落到 _IO_str_finish 经 _s._free_buffer 调 system](binary-pwn-heap-io-str-jumps-finish-free-buffer-system.md) | verified | high | 2026-11-08 |
| [glibc 2.25 两次 large bin attack：改 _IO_2_1_stdout_ 泄堆与 libc，再改 _IO_list_all 经 _IO_str_jumps 伪造 FILE 栈迁移到 mmap ROP 做 ORW](binary-pwn-heap-glibc225-double-largebin-stdout-leak-io-list-all-strjumps-orw.md) | verified | medium | 2026-12-16 |
| [glibc 2.26+ tcache 下泄 libc：>0x408 的块 free 直接进 unsorted bin；只能申请 ≤0x408 时先填满 tcache bin 的 7 个块，第 8 次 free 才落入 unsorted bin 读 fd](binary-pwn-heap-tcache-libc-leak-unsorted-bin-fill-seven.md) | verified | high | 2026-12-17 |
| [glibc 2.27 tcache counts 覆写为 7：受限 malloc/free 次数下迫使 0x90 块落入 unsorted bin 泄 libc，再毒化 free_hook 打 one_gadget](binary-pwn-heap-glibc227-tcache-counts-force-unsorted-leak-freehook-onegadget.md) | verified | high | 2026-12-14 |
| [glibc 2.27 单指针限次 free 堆题：tcache double free + 3 字节部分覆写 fd 以 1/4096 爆破命中 stdout 指针槽泄 libc，再毒化 __malloc_hook/__realloc_hook 用 realloc 调栈打 one_gadget](binary-pwn-heap-glibc227-tcache-dup-partial-overwrite-stdout-malloc-realloc-hook-onegadget.md) | verified | medium | 2026-12-15 |
| [glibc 2.27 菜单堆题：重复 free 填满 tcache 后进 unsorted，fd 低 2 字节部分覆写 _IO_2_1_stdout_（1/16 爆破）泄 libc，再毒化 free_hook 打 one_gadget](binary-pwn-heap-glibc227-realloc-menu-tcache-fill-unsorted-stdout-partial-overwrite-freehook-onegadget.md) | verified | medium | 2026-12-14 |
| [glibc 2.29 vtable 段可写 + fclose FSOP：覆写 _IO_helper_jumps.__finish 为 setcontext+53，借 rdx=当前 vtable 栈迁移 ORW](binary-pwn-heap-glibc229-writable-vtable-fclose-finish-setcontext.md) | verified | high | 2026-12-14 |
| [glibc 2.30 禁 0x70 块的 fastbin dup 变种：两轮 dup 在 main_arena 伪造 0x60 块改写 top，绕过 2.29 top size 检查打 __malloc_hook](binary-pwn-heap-fastbin-dup-mainarena-top-hook-0x24.md) | verified | medium | 2026-12-11 |
| [glibc 2.31 off-by-null 无 UAF：伪造 prev_size 落入 unsorted bin 合并出重叠块，tcache 投毒打 __free_hook](binary-pwn-heap-glibc231-offby-null-no-uaf-overlap-tcache-freehook.md) | verified | high | 2026-11-13 |
| [glibc 2.31 tcache counts 校验下的 __malloc_hook 毒化：至少两个同尺寸 chunk 入 bin 才能把 fd 改成 hook 并取 one_gadget](binary-pwn-heap-glibc231-tcache-counts-malloc-hook-onegadget.md) | verified | medium | 2026-11-08 |
| [glibc 2.31 UAF edit 清 tcache key：同一 chunk 反复 free 填满 tcache，切分 unsorted 块泄 libc 后毒化 __free_hook](binary-pwn-heap-glibc231-tcache-key-clear-repeated-free-freehook.md) | verified | medium | 2026-11-11 |
| [glibc 2.31 UAF 堆题：largebin attack 覆写 mp_.tcache_bins 让 large chunk 进 tcache，毒化 __free_hook 为 system](binary-pwn-heap-uaf-largebin-mp-tcache-bins-freehook-system.md) | verified | high | 2026-11-13 |
| [glibc 2.31 无 edit 堆题：fastbin 双 free 后倒灌 tcache，重叠块改 fd 打 __free_hook→system](binary-pwn-heap-glibc231-fastbin-stash-tcache-freehook-system.md) | verified | high | 2026-11-11 |
| [glibc 2.31+ 高版本 large bin attack：中间插入分支的双链表检查与 bk/bk_nextsize 双写点](binary-pwn-heap-largebin-attack-glibc231-middle-insert-checks.md) | verified | medium | 2026-11-06 |
| [glibc 2.32+ safe-linking 下 tcache fd 劫持：空 bin 泄露页号重编码指针打 __free_hook](binary-pwn-heap-glibc232-safe-linking-page-leak-freehook-onegadget.md) | verified | high | 2026-11-13 |
| [glibc 2.35 exit 链利用：largebin attack 同时改 __exit_funcs 与 TLS pointer_chk_guard，伪造 initial 调 system](binary-pwn-heap-exit-initial-largebin-tls-key-forge.md) | verified | medium | 2026-11-08 |
| [glibc 2.35 fastbin reverse into tcache：fastbin 必须恰好 7 块，改写最后一个 chunk 的 fd 实现任意地址分配](binary-pwn-heap-glibc235-fastbin-reverse-into-tcache-last-fd-arbitrary-alloc.md) | verified | medium | 2026-11-08 |
| [glibc 2.35 House of Botcake 变体：0x20 间隔块用 malloc_consolidate 合并后再 unlink，tcache 毒化 _IO_list_all + House of Apple2](binary-pwn-heap-glibc235-botcake-malloc-consolidate-io-list-all-apple2.md) | verified | medium | 2026-11-08 |
| [glibc 2.35 largebin attack 改 _IO_list_all：fake wide FILE 经 setcontext 转 openat2 ORW](binary-pwn-heap-largebin-io-list-all-wide-file-setcontext-orw.md) | verified | high | 2026-11-05 |
| [glibc 2.35 off-by-null + unlink 劫持 bss chunk/size 数组：改大 size 造堆溢出，largebin attack 改写 stderr 指针 + House of Apple2 执行 system](binary-pwn-heap-glibc235-offby-null-unlink-bss-size-array-largebin-apple2-stderr.md) | verified | medium | 2026-11-12 |
| [glibc 2.35 off-by-null + 高版本 unlink：伪造 size/prev_size 通过检查，劫持全局 chunk 数组、__environ 泄露栈并 ROP](binary-pwn-heap-glibc235-offby-null-unlink-chunks-array-stack-rop.md) | verified | medium | 2026-11-06 |
| [glibc 2.35 tcache key 清零绕过 double free：safe-linking 毒化到栈泄露 libc 后写 ROP](binary-pwn-heap-glibc235-tcache-key-clear-stack-poison-rop.md) | verified | medium | 2026-11-08 |
| [glibc 2.35 UAF + tcache safe-linking 打全局 ptr 数组：environ 泄栈后改 edit 的 rbp 写 ROP，避开 tcache_key 清零](binary-pwn-heap-glibc235-uaf-tcache-ptr-array-rbp-rop.md) | verified | medium | 2026-11-08 |
| [glibc 2.35 单 chunk UAF：清零 tcache key 绕过 double free + 覆写 counts 扩容，environ 泄露栈后 ROP](binary-pwn-heap-glibc235-tcache-counts-key-clear-environ-rop.md) | verified | medium | 2026-11-08 |
| [glibc 2.35 堆题打栈：environ 前置 chunk 越界读泄栈、tcache 毒化栈帧写 ORW](binary-pwn-heap-glibc235-environ-front-chunk-overread-stack-orw.md) | verified | high | 2026-11-08 |
| [glibc 2.35 无 UAF 堆溢出：相邻块覆盖泄 libc/heap，large bin attack 改 _IO_list_all 伪造 wide FILE 经 leave_ret 转 open/read/write](binary-pwn-heap-glibc235-overflow-largebin-io-list-all-wide-file-orw.md) | verified | high | 2026-11-09 |
| [glibc 2.35 沙箱堆题：UAF 写 bk_nextsize 打 largebin attack 改大全局 read 长度变量，栈溢出泄漏后 ROP ORW](binary-pwn-heap-largebin-attack-global-read-length-stack-overflow-orw.md) | verified | high | 2026-12-13 |
| [glibc 2.36 的 _IO_wfile wide 虚表 FSOP：用 mov rdx,rbx; call [rax+0x38] magic gadget 补 rdx 接 setcontext+61，mprotect 堆页执行 ORW shellcode](binary-pwn-heap-glibc236-wfile-rdx-rbx-magic-gadget-setcontext-orw.md) | verified | medium | 2026-12-13 |
| [glibc 2.37 UAF 链：tcache 毒化全局结构体 + environ 泄露栈 + 栈上 ROP](binary-pwn-heap-uaf-tcache-poison-global-environ-stack-rop.md) | verified | medium | 2026-11-05 |
| [glibc 2.38 off-by-null + largebin 泄露 + tcache_perthread_struct 劫持：伪 counts/entries 返回 stdout 做 IO leak，再投毒栈写 ROP](binary-pwn-heap-glibc238-offby-null-largebin-tcache-perthread-stdout-stack-rop.md) | verified | high | 2026-11-13 |
| [glibc 2.39 largebin attack + House of Apple2 直接 system：tcache 指针加密与 libc 基址高位随机化下的泄露适配](binary-pwn-heap-glibc239-largebin-apple2-tcache-encryption-libc-highbyte.md) | verified | medium | 2026-11-08 |
| [glibc 2.39 largebin attack 改写 mp_.tcache_bins：放大 tcache 上限后毒化栈返回地址](binary-pwn-heap-largebin-attack-mp-tcache-bins-stack-rop.md) | verified | high | 2026-11-05 |
| [glibc 2.39 leakless RCE：largebin attack 放大 mp_.tcache_bins 后从堆数据分配出 stdout，再以 house of cat/emma FSOP 执行 system](binary-pwn-heap-leakless-mp-tcache-bins-stdout-fsop.md) | verified | high | 2026-11-06 |
| [glibc 2.39 tcache safe-linking fd 泄露栈：绕过 environ 的 0x10 对齐限制并把 chunk 分配到栈上](binary-pwn-heap-tcache-safe-linking-stack-leak-chunk-to-stack.md) | verified | medium | 2026-11-06 |
| [glibc 2.41 exit handler 攻击：覆写 pointer_guard 后伪造 initial __exit_funcs 调 system](binary-pwn-heap-glibc-exit-initial-pointer-guard-forge-system.md) | verified | high | 2026-11-07 |
| [glibc 2.41 Tcache Reverse Into Fastbin + fastbin dup：受限 UAF 下构造任意地址分配](binary-pwn-heap-tcache-reverse-into-fastbin-fastbin-dup-arbitrary-alloc.md) | verified | high | 2026-11-07 |
| [glibc 2.42+ tcache_key 绕过：UAF 清 key 构造 tcache dup，poisoning 覆写 free@GOT 到 system](binary-pwn-heap-glibc243-tcache-key-bypass-got-system.md) | verified | high | 2026-11-05 |
| [glibc 2.43 tcache_perthread_struct 劫持：改写 entries 实现任意地址分配与栈 ROP](binary-pwn-heap-glibc243-tcache-perthread-struct-hijack.md) | verified | medium | 2026-11-05 |
| [glibc first-fit 复用与 UAF：free 非 fastbin 块进 unsorted bin 后，大小足够的 malloc 取回同一 chunk，未置空的悬垂指针与新指针指向同一地址](binary-pwn-heap-first-fit-unsorted-bin-reuse-uaf-dangling-pointer.md) | verified | high | 2026-12-20 |
| [glibc setlocale(LC_ALL,"") 的 LC_* 类别环境变量堆布局：按值长度控块大小、按类别顺序释放进 tcache](binary-pwn-heap-glibc-setlocale-lc-category-tcache-grooming.md) | verified | medium | 2026-12-10 |
| [glibc ≤2.23 IO_FILE vtable 劫持基础：改 FILE->vtable(fp+0xd8) 指向可控假 _IO_jump_t，在 fwrite/fread/fclose 会调用的槽位填 system，首参 FILE 即命令串](binary-pwn-heap-io-file-vtable-hijack-fake-vtable-io-jump-t.md) | verified | medium | 2026-12-15 |
| [glibc ≤2.28 off-by-null：伪造 prev_size 指向已释放 chunk，利用 unlink 检查缺陷合并出重叠 unsorted chunk](binary-pwn-heap-glibc228-offby-null-prev-size-unlink-overlap.md) | verified | medium | 2026-11-08 |
| [glibc 多线程堆的部分指针覆盖泄露：改数据指针末两字节指向 thread arena 的 main_arena 指针，environ 地址含 \x00 时改用 __libc_argv 泄露栈](binary-pwn-heap-thread-arena-partial-pointer-leak-main-arena-argv.md) | verified | high | 2026-12-13 |
| [HackNote 型 UAF：struct 与 content 双分配，重建 note 时新 content 落到旧 struct 上覆写函数指针](binary-pwn-heap-hacknote-content-overlaps-struct-funcptr.md) | verified | high | 2026-11-09 |
| [HackNote：edit 用 strlen 重算大小制造 off-by-one，篡改相邻 chunk size 成 chunk overlap，fastbin attack 改 __malloc_hook 执行 shellcode](binary-pwn-heap-hacknote-offbyone-strlen-size-overlap-fastbin-malloc-hook-shellcode.md) | verified | high | 2026-11-13 |
| [heap2 UAF 认证绕过：free(auth) 后 strdup 连续复用相邻 chunk 覆盖 auth 标志](binary-pwn-heap-uaf-strdup-reuse-auth-flag.md) | verified | high | 2026-11-08 |
| [House of Apple 2 覆盖 _IO_2_1_stderr_ 从 exit 触发 FSOP 拿 shell](binary-pwn-heap-house-of-apple-2-stderr-fsop.md) | verified | high | 2026-11-04 |
| [House of Apple 3：伪造 _IO_FILE->_codecvt 经 __libio_codecvt_in 调 __gconv_fct 控制执行流的 glibc FSOP](binary-pwn-heap-house-of-apple3-codecvt-gconv-fct-fsop.md) | verified | high | 2026-11-14 |
| [House of Apple2 glibc 2.38 单块收拢布局：_wide_data 复用 FILE 自身、一次 largebin attack 接 system(fp)](binary-pwn-heap-house-of-apple2-glibc238-single-chunk-wide-data-alias.md) | verified | high | 2026-12-13 |
| [House of Apple2 源码级复现：largebin attack 改 _IO_list_all + _IO_wfile_overflow/_IO_wdoallocbuf 劫持 _wide_vtable](binary-pwn-heap-house-of-apple2-source-analysis-largebin-system.md) | verified | medium | 2026-11-06 |
| [House of Apple2 部分覆盖 chunk header：_wide_data 错位修正 + svcudp_reply+26 经 fake xdr_ops 栈迁移 ORW](binary-pwn-heap-house-of-apple2-chunk-header-svcudp-reply-xdr-ops-orw.md) | verified | high | 2026-11-06 |
| [House of Atum：仅 2 个 0x50 chunk 的 no-clear UAF 堆题——填满 tcache 后借 fastbin 与 tcache 指针表示差做 2 字节部分覆写（tcache_entry[3]→堆头），把堆头 0x250 块送进 unsorted bin 泄 libc 再打 free_hook](binary-pwn-heap-house-of-atum-uaf-tcache-fastbin-partial-overwrite-heap-head-unsorted-leak-freehook.md) | verified | medium | 2026-12-19 |
| [House of Banana：伪造 _rtld_global._ns_loaded 的 link_map 链，借 _dl_fini 的 DT_FINI_ARRAY 在 exit 时执行 shell](binary-pwn-heap-house-of-banana-link-map-dl-fini.md) | verified | high | 2026-11-08 |
| [House of Blindless：无泄露相对写改 link_map，低位覆盖 DT_FINI 指针经 _dl_fini 调 system@plt](binary-pwn-heap-house-of-blindless-link-map-dt-fini-low-byte.md) | verified | high | 2026-11-13 |
| [House of Botcake + 伪造 _IO_2_1_stdout 泄 environ：二次重叠把 ORW 链写到栈返回地址（seccomp 仅禁 execve）](binary-pwn-heap-botcake-io-leak-environ-stack-orw.md) | verified | high | 2026-11-13 |
| [House of Botcake 无 edit/show 实战：stdout IO leak 后借 unsorted 切割布置第二条 tcache 链，二次投毒打 __free_hook](binary-pwn-heap-house-of-botcake-second-poisoning-io-leak-freehook.md) | verified | high | 2026-11-13 |
| [House of Botcake：填满 tcache + unsorted bin 合并绕过 double free 检查，重新投毒 tcache](binary-pwn-heap-house-of-botcake-tcache-poison.md) | verified | high | 2026-11-05 |
| [House of Cat 的 glibc 2.39 FSOP 适配：伪造 FILE 补 _lock 过 _IO_flockfile，并用链首节点 write_base 给 _IO_wfile_seekoff 第 4 参数 mode 留非零残值](binary-pwn-heap-house-of-cat-glibc239-fsop-lock-mode-leftover.md) | verified | high | 2026-12-13 |
| [House of Cat：伪造 IO_FILE 借 _IO_wfile_seekoff → _IO_switch_to_wget_mode → _IO_WOVERFLOW 无 vtable 检查劫持 _wide_vtable，经 FSOP / __malloc_assert 触发并 setcontext 栈迁移 RCE](binary-pwn-heap-house-of-cat-wfile-seekoff-wide-vtable-bypass-vtable-check.md) | verified | high | 2026-11-08 |
| [House of Corrosion（glibc 2.27/2.29）：改 global_max_fast 获得 fastbin 任意写，transplant 篡改 stderr 经 _IO_str_overflow 起 shell](binary-pwn-heap-house-of-corrosion-global-max-fast-stderr-iostr-overflow.md) | verified | medium | 2026-12-14 |
| [House of Corrosion：放大 global_max_fast 后用超大 chunk 造成 main_arena.fastbinsY 数组越界写，按 size=(target-top)*2-0x10 精确落到 _IO_list_all / printf 表并配合 House of Husk 取 one_gadget](binary-pwn-heap-house-of-corrosion-fastbiny-oob-io-list-all-null-fp.md) | verified | high | 2026-11-09 |
| [House of Einherjar：off-by-null 清 PREV_INUSE + 伪造 prev_size/fake chunk 向前合并，堆重叠后 tcache poisoning 任意地址分配](binary-pwn-heap-house-of-einherjar-offby-null-fake-chunk-tcache-poison.md) | verified | high | 2026-11-07 |
| [House of emma：伪造 _IO_cookie_jumps 虚表 + PTR_MANGLE 函数指针，largebin attack 改写 stderr 与 pointer_guard 后经 malloc_assert 触发任意调用](binary-pwn-heap-house-of-emma-cookie-jumps-pointer-guard.md) | verified | medium | 2026-11-13 |
| [House of Force 负向小步回退：top size 改为 -1 后用负向申请把 top 拉回堆基址，下一次分配覆盖堆起始处的函数指针表](binary-pwn-heap-house-of-force-negative-request-heap-start-pointer-table.md) | verified | medium | 2026-12-14 |
| [House of Force 进阶：无堆泄露时改 top size 为 -1，负向申请把堆控回 tcache 头，毒化 fd/entries 打 __malloc_hook](binary-pwn-heap-house-of-force-negative-alloc-tcache-header-poison-malloc-hook.md) | verified | medium | 2026-12-13 |
| [House of Force：改 top chunk size 为极大值后一次任意大小申请把 top 挪到 __malloc_hook，再申请写入 system](binary-pwn-heap-house-of-force-topchunk-to-malloc-hook.md) | verified | high | 2026-11-08 |
| [House of Husk 变体（glibc 2.36）：largebin attack 放大 global_max_fast 后借 fastbin 数组越界改写 printf 两张注册表，按程序自有格式符（%d）触发 one_gadget](binary-pwn-heap-house-of-husk-largebin-global-max-fast-printf-spec-trigger.md) | verified | high | 2026-12-13 |
| [House of Husk（glibc 2.23–2.35）：unsorted bin attack 放大 global_max_fast，借 main_arena fastbin 数组改写 __printf_function_table/__printf_arginfo_table 后 printf("%X") 调 one_gadget](binary-pwn-heap-house-of-husk-printf-arginfo-table-global-max-fast-onegadget.md) | verified | high | 2026-11-07 |
| [House of Husk：劫持 __printf_function_table 与 __printf_arginfo_table[spec] 实现一次任意函数调用](binary-pwn-heap-house-of-husk-printf-arginfo-table.md) | verified | high | 2026-11-07 |
| [House of kiwi：__malloc_assert → fflush(stderr) 劫持 _IO_file_jumps.sync 为 setcontext+61，借 IO_helper_jumps 迁到堆上 ROP（glibc 2.29+ 无 exit/无 hook 场景）](binary-pwn-heap-house-of-kiwi-malloc-assert-file-jumps-sync-setcontext.md) | verified | medium | 2026-11-13 |
| [House of Lore：伪造 small bin 的 bk/fd 链把目标地址挂入 smallbin，两次 malloc 在栈等任意地址分配 chunk（glibc 2.23-2.30）](binary-pwn-heap-house-of-lore-smallbin-fake-chunk.md) | verified | high | 2026-11-08 |
| [House of Obstack：glibc 2.37 以下 _IO_obstack_jumps 的 overflow→xsputn→obstack chunkfun 链，exit 刷 stderr 时经伪造 obstack 调 system 或 setcontext ORW](binary-pwn-heap-house-of-obstack-io-obstack-jumps-xsputn-chunkfun-system-orw.md) | verified | high | 2026-12-13 |
| [House of Orange 式 unsorted bin attack + FSOP：改 _IO_list_all 为 main_arena，借 0x60 smallbin 伪造 FILE vtable 调 system](binary-pwn-heap-house-of-orange-unsortedbin-io-list-all-fsop-system.md) | verified | high | 2026-11-06 |
| [House of Peach：无 free 函数时借 sysmalloc 释放旧 top chunk 伪造 unsorted/largebin](binary-pwn-heap-house-of-peach-top-chunk-sysmalloc-largebin.md) | verified | high | 2026-11-06 |
| [House of Pig（glibc 2.31–2.34）：largebin attack 改 _IO_list_all + tcache stashing unlink 植入 __free_hook-0x10 + _IO_str_overflow 的 malloc/memcpy 覆写 system](binary-pwn-heap-house-of-pig-io-str-overflow-tcache-stashing-freehook-system.md) | verified | high | 2026-11-07 |
| [House of Rabbit：malloc_consolidate 不校验 fastbin size，BSS 伪造 chunk 经 unsorted/largebin 改写 size 实现任意地址分配](binary-pwn-heap-house-of-rabbit-malloc-consolidate-fake-chunk-largebin-arbitrary-alloc.md) | verified | high | 2026-11-08 |
| [House of Roman：无 libc 泄露下 fastbin 局部覆写 + unsorted bin attack 把 __malloc_hook 改写为 one_gadget（12-bit 爆破）](binary-pwn-heap-house-of-roman-fastbin-unsortedbin-malloc-hook-bruteforce.md) | verified | high | 2026-11-08 |
| [House of Snake：glibc 2.37 新 vtable _IO_printf_buffer_as_file_jumps 的 overflow→obstack chunkfun 链，FSOP 调用任意函数](binary-pwn-heap-house-of-snake-printf-buffer-as-file-obstack.md) | verified | high | 2026-12-13 |
| [House of Spirit：用 BSS 全局计数与指针拼出 0x40 假 fastbin chunk，free 后重新 malloc 覆盖 message 指针劫持 strlen GOT](binary-pwn-heap-house-of-spirit-bss-counter-fake-chunk-strlen-got.md) | verified | medium | 2026-11-09 |
| [House of Storm：unsorted bin + large bin 双写伪造任意地址 chunk 劫持 __free_hook](binary-pwn-heap-house-of-storm-unsorted-largebin-fake-chunk.md) | verified | high | 2026-11-05 |
| [House of 一骑当千：free_hook 直呼 setcontext 入口，借 ABI 的 rdi 参数恢复 ucontext 完成栈迁移 ORW](binary-pwn-heap-house-of-yiqidangqian-setcontext-entry-orw.md) | verified | high | 2026-12-13 |
| [i386 资料管理题：atoi 负长度走 bss 分支的 read 巨值溢出伪造 buf/nbytes 泄任意地址；一次性 Exchange 的 *(a+12)=b 改写 main_arena.top 到 read@GOT 前，malloc 落点覆盖 GOT 写 one_gadget](binary-pwn-heap-i386-negative-len-arb-read-exchange-mainarena-top-got-onegadget.md) | verified | medium | 2026-12-22 |
| [IO_FILE 缓冲指针任意读写：fwrite 把 _IO_write_base.._IO_write_ptr 当待刷缓冲泄任意内存，fread 用 _IO_buf_base.._IO_buf_end 把 stdin 读进任意地址](binary-pwn-heap-iofile-buffer-ptr-fwrite-fread-arbitrary-rw.md) | verified | high | 2026-12-14 |
| [IO_FILE 缓冲指针攻击：负索引越界改全局 log_file 的 _IO_read_ptr 任意读泄 libc，再借 _IO_buf_base 同步 _IO_write_ptr 把 atoi@GOT 写成 system（glibc 2.35 免 vtable 劫持）](binary-pwn-heap-iofile-logfile-buffer-ptr-negative-index-arbitrary-rw.md) | verified | medium | 2026-12-10 |
| [jemalloc chunk 头损坏：控制堆分配逼出新的 arena → 溢出前一 arena 最后一个 region（物理紧邻新 arena）改写 arena_chunk_t 头 → 在新 arena 的 region 上 free 后堆管理信息被改 → 下次 malloc 返回指向前一 arena 已分配空间的 region](binary-pwn-heap-jemalloc-chunk-header-corruption-new-arena-overlap.md) | verified | medium | 2026-12-20 |
| [jemalloc run 头损坏：溢出 run 最后一个 region 改写下一个 run 的 arena_run_t 头 → 之后 malloc 该大小类返回指向前一个 run 的 region](binary-pwn-heap-jemalloc-run-header-corruption-malloc-previous-run.md) | verified | medium | 2026-12-20 |
| [jemalloc 无 chunk 头：free 块内任意地址都释放整块，误传 &p_fun_chunk 释放掉 table 造成 stale 指针与多块重叠，取得任意读写后改函数指针走 setcontext](binary-pwn-heap-jemalloc-free-anywhere-in-chunk-whole-chunk-free-overlap.md) | verified | medium | 2026-11-09 |
| [jemalloc 相邻 region 覆盖与堆风水：同大小类 region 同 run 内连续且无内联元数据 → 溢出到相邻 victim region；批量分配补洞逼出新 run → 受控 victim 分配 → 隔一释放制造空洞 → 溢出对象落入空洞紧邻 victim](binary-pwn-heap-jemalloc-adjacent-region-overwrite-heap-feng-shui.md) | verified | medium | 2026-12-20 |
| [jemalloc（2012 版 / Firefox 用）结构：chunk（Firefox 1MB）→ run → region（small/medium/large/huge），arena（Firefox 仅 1 个）线程绑定，bin/runcur 与 run 位掩码元数据；同 run 内 region 之间无内联元数据，无 unlink/frontlink 概念](binary-pwn-heap-jemalloc-architecture-chunk-arena-run-region-bin-internals.md) | verified | medium | 2026-12-20 |
| [Largebin Attack 泄漏 stdout：一次把堆地址写进 _IO_2_1_stdout_._flags，再一次错位用堆地址最高字节 0x00 清 _IO_write_base 低字节](binary-pwn-heap-largebin-stdout-flags-heap-addr-writebase-nullbyte-leak.md) | verified | medium | 2026-12-16 |
| [Largebin Attack 高低版本差异：2.31 前双写 vs 2.31+ 小者插入分支单写绕过检查](binary-pwn-heap-largebin-attack-version-diff-smaller-insert-bypass.md) | verified | high | 2026-11-08 |
| [largebin 插入任意写劫持 _dl_open_hook：伪造 unsorted 链（bk 串 0x400/0x30/0x420/0x30）后插 A->bk=_dl_open_hook-0x10、bk_nextsize=_dl_open_hook-0x20，C 入 largebin 时把 C 写进 _dl_open_hook，C 内放 __libc_dlsym+4 跳 [hook+8] one_gadget](binary-pwn-heap-largebin-dl-open-hook-dlsym-forge.md) | verified | medium | 2026-12-21 |
| [libc 2.35 菜单堆题：edit 的 num>cnt 越界下标编辑已 free 的 routes[0]，unsorted 泄露 + largebin attack + House of Apple2 ORW](binary-pwn-heap-edit-oob-freed-largebin-house-of-apple2-orw.md) | verified | medium | 2026-11-08 |
| [malloc(8*size) 乘法回绕后逻辑长度与实际分配不一致：用 shuffle 交换越界换出 libc/堆指针，safe-linking 投毒后 FSOP](binary-pwn-heap-malloc-size-wrap-shuffle-oob-swap-fsop.md) | verified | medium | 2026-12-13 |
| [malloc_init_state 攻击：清零 global_max_fast 与 arena flags 触发重初始化，top 落入 main_arena 后连续分配打 __free_hook](binary-pwn-heap-malloc-init-state-attack-arena-top-hooks.md) | verified | high | 2026-12-13 |
| [mark 与指针分离的 note 管理器 UAF：delete 只清 mark、元数据小堆块可被重新分配，变成任意读与任意 free](binary-pwn-heap-mark-pointer-split-metadata-uaf-arbitrary-read-free.md) | verified | medium | 2026-11-08 |
| [merge 功能用 strcpy/strcat 拼接无 NUL 输入：字符串复制越界改写相邻 chunk size 造重叠，tcache 投毒 __free_hook](binary-pwn-heap-merge-strcat-unterminated-overflow-size-overlap-tcache-freehook.md) | verified | medium | 2026-12-14 |
| [Netatalk afpd DSI 堆溢出远程利用：自定义 TCP 栈制造发送阻塞触发 dsi_writeinit 溢出，改 datalen 借重放缓存泄露 hash_t 破 ASLR，覆写前向缓冲指针任意写并改 preauth_switch 调 afprun 得 root](binary-pwn-heap-netatalk-dsi-custom-tcp-stack-datalen-leak-afprun.md) | verified | high | 2026-11-14 |
| [nginx rewrite+set 双引擎 is_args 不一致堆溢出（CVE-2026-42945）：+ 号 1→3 展开冲爆 buffer](binary-pwn-heap-nginx-rewrite-isargs-dual-engine-overflow.md) | verified | high | 2026-11-05 |
| [off-by-null + unlink 把 heap[32] 指针改到堆指针数组前 0x18（pwn1）：0xf8 大小一次写入覆盖 heap[29..32] 与 bss key1/key2 解锁 edit/puts，三槽同指一地址反复改写，puts 泄 free 后 __free_hook 打 onegadget](binary-pwn-heap-pwn1-offbynull-unlink-heap-array-slot-key-gate-freehook-onegadget.md) | verified | medium | 2026-12-15 |
| [off-by-null 夹心饼合并再切割：两个索引指向同一物理块实现 double free，tcache 投毒 __free_hook 打 one_gadget](binary-pwn-heap-offby-null-sandwich-overlap-recut-double-free-tcache-freehook.md) | verified | medium | 2026-12-14 |
| [off-by-null 清 PREV_INUSE + 伪造 chunk unsafe unlink 劫持全局 note 指针数组（任意指针+长度）→ shellcode 写程序 mmap 的 RWX 页，再借数组槽伪造块 free 进 unsorted 残留 libc 指针、改低字节打 __malloc_hook 为 shellcode 地址](binary-pwn-heap-offby-null-unlink-note-array-hijack-rwx-mmap-shellcode-malloc-hook.md) | verified | medium | 2026-12-15 |
| [off-by-null（scanf 自动补 \0）把 0x110 unsorted bin 缩成 0x100 留 0x10 hole：在偏移 0xb0 伪造 free chunk 借 ghost 块 fd/bk 反指过 unlink check，free 后块向后合并出 0x1c0 重叠 unsorted bin，再借交叉区改 bk 进入 unsorted bin attack](binary-pwn-heap-offby-null-shrink-unsorted-hole-fake-chunk-unlink-overlap-unsorted-attack.md) | verified | medium | 2026-12-21 |
| [off-by-one + unsorted bin attack 放大 global_max_fast：fastbin 部分覆写 stdout-0x51 泄露后伪造 stderr vtable __overflow=onegadget](binary-pwn-heap-offbyone-global-max-fast-stdout-leak-stderr-vtable-overflow.md) | verified | medium | 2026-12-14 |
| [off-by-one NUL 清 PREV_INUSE + 伪造 chunk 过 unlink 检查：FD/BK 取 description 字段位置减 0x18/0x10 让检查自指，unlink 改写自身指针后任意读写，unsorted 泄 libc 改 __free_hook 为 system](binary-pwn-heap-offbyone-unlink-check-bypass-descptr-rewrite-arb-rw-freehook-system.md) | verified | medium | 2026-12-15 |
| [off-by-one 改相邻 chunk size + 填满 tcache 迫使 free 入 unsorted：切割重叠泄露 main_arena 后打 __free_hook](binary-pwn-heap-offbyone-extend-tcache-full-unsorted-overlap-freehook.md) | verified | high | 2026-12-13 |
| [Overlapping Chunks 2：free 前把 size 改大让 nextchunk 落到已释放邻居，free 时向后合并出覆盖中间在用 chunk 的大空闲块](binary-pwn-heap-overlapping-chunks-2-free-enlarge-forward-consolidate.md) | verified | high | 2026-12-20 |
| [Overlapping Chunks：free 进 unsorted 后再改大 chunk 的 size，按假 size 请求一次取回覆盖相邻在用 chunk 的重叠块](binary-pwn-heap-overlapping-chunks-free-then-enlarge-size.md) | verified | high | 2026-12-20 |
| [pack 压缩后 stale cap：note data 缩小但 cap 未同步，show/edit 越界读写相邻 note 并改全局 exit 函数指针低字节](binary-pwn-heap-pack-stale-cap-oob-note-struct-function-pointer.md) | verified | high | 2026-11-06 |
| [printf 触发的 House of Apple2：__malloc_assert→__fxprintf→_IO_wfile_xsputn→_IO_wfile_overflow→_wide_vtable 劫持，top chunk size 破坏与 close(0) ORW](binary-pwn-heap-malloc-assert-wfile-xsputn-apple2-wide-vtable-orw.md) | verified | high | 2026-11-14 |
| [printf_chk 用户可控格式串 %a 泄 libc + 「同尺寸不许重复」校验被 size 掩码 &~7 绕过（0/8/16/24 请求同落 0x20 tcache bin）后 tcache double free 打 __free_hook=system](binary-pwn-heap-printf-chk-format-a-leak-size-mask-dup-check-bypass-tcache-dup-freehook-system.md) | verified | medium | 2026-12-15 |
| [protobuf 堆题 chunk_sizes 与真实块大小解耦：edit 越界写/超长 show 泄 libc 与堆，tcache 毒化 _IO_list_all 走 House of Cat 栈迁移读 ORW（glibc 2.39）](binary-pwn-heap-protobuf-size-overread-tcache-io-list-all-house-of-cat-orw.md) | verified | medium | 2026-12-10 |
| [protobuf 堆题 ez_buf：固定 0x30 memcpy 过读泄 libc、UAF 泄 safe-linked tcache 得堆基址，fastbin double free 后毒化 tcache 到 GOT 写 one_gadget](binary-pwn-heap-protobuf-ez-buf-memcpy-overread-tcache-safelink-got-onegadget.md) | verified | medium | 2026-11-09 |
| [protobuf 消息驱动的 note 管理器 free 后清零写到固定偏移（写 A060 而非真实 chunk A460）造成稳定 UAF：unsorted bin 泄 libc/heap → free_hook → magic gadget 转 rdx → setcontext+61 → mprotect 堆页 → ORW shellcode](binary-pwn-heap-protobuf-free-zero-wrong-slot-uaf-freehook-mprotect-shellcode.md) | verified | medium | 2026-11-09 |
| [protobuf-c 协议堆题 free/overlap 链：content 长度控块伪造大 chunk 泄露 libc/heap，tcache 污染 _IO_list_all 走 wide FILE 魔术 gadget ORW](binary-pwn-heap-protobuf-c-free-overlap-fsop-orw.md) | verified | medium | 2026-11-06 |
| [Protostar heap3 负数 size 触发 fastbin unlink：伪造 fd/bk 覆盖 puts@GOT 跳堆上 shellcode](binary-pwn-heap-heap3-negative-size-fastbin-unlink-puts-got-shellcode.md) | verified | high | 2026-11-08 |
| [QuickJS sort/__defineSetter__ 引用计数 UAF：JSObject/JSString/ArrayBuffer 类型混淆 → addrof 与任意读写，覆盖 parseFloat C 函数指针控制 RIP](binary-pwn-heap-quickjs-array-sort-setter-refcount-uaf-type-confusion-arb-rw.md) | verified | high | 2026-12-14 |
| [QuickJS 补丁引入的双重弹栈 UAF：OP_put_var 异常路径重复释放，经 JSString 越界泄露与 TypedArray 任意读写劫持 JSRuntime.mf 执行 system("/bin/sh")](binary-pwn-heap-quickjs-put-var-double-pop-uaf-jsruntime-hijack.md) | verified | high | 2026-11-06 |
| [read 遇 NUL/换行即停并写终止符：对同一堆缓冲区先长后短反复 fill，NUL 之后的旧字节保留为残留，可在堆上拼出含 NUL 的 fake chunk 头](binary-pwn-heap-read-stop-nul-short-fill-heap-residue-fake-chunk.md) | verified | high | 2026-12-21 |
| [readn 长度参数为 0 退化为无界写入造成堆溢出：改 chunk size 进 unsorted bin 泄 libc，House of Orange 的 unsortedbin attack 劫持 _IO_list_all + _IO_str_jumps-8 vtable 调 system](binary-pwn-heap-readn-size0-unbounded-overflow-house-of-orange-io-str-jumps-system.md) | verified | high | 2026-12-15 |
| [realloc 扩容把 post 内容块 free 进 unsorted bin，新注册用户复用该块时残留 qword 落成 USER.pet 指针：伪造 PET 用 Pet Name 泄任意地址、rename 经 petname 写任意地址把 free@got 改成 system，abandon 时 free('/bin/sh')](binary-pwn-heap-realloc-unsorted-user-pet-pointer-arb-rw-free-got-system.md) | verified | medium | 2026-12-18 |
| [realloc 放大进入相邻空闲 chunk：_int_realloc 直接 unlink_chunk 造 overlapping，再分割实现任意地址申请](binary-pwn-heap-realloc-expand-unlink-overlap-arbitrary-alloc.md) | verified | high | 2026-12-10 |
| [realloc 菜单题 off-by-one 改相邻 chunk size 造 tcache overlapping，改 fd 打 __free_hook + setcontext 栈迁移 ORW（广东 GirlFriend）](binary-pwn-heap-realloc-menu-offbyone-tcache-overlap-freehook-setcontext-orw.md) | verified | high | 2026-12-10 |
| [Redis HyperLogLog 稀疏编码越界写（CVE-2025-32023）：改相邻 SDS 类型伪造超长字符串泄堆，伪造 module robj 的 free 回调走 ROP](binary-pwn-heap-redis-hll-sparse-oob-sds-type-fake-robj-module-rop.md) | verified | high | 2026-11-06 |
| [Redis Stream NACK 共享导致 Double Free：恶意 RDB + DELCONSUMER 的堆利用 RCE](binary-pwn-heap-redis-stream-nack-double-free-rce.md) | verified | high | 2026-11-05 |
| [Robo_admin 堆题链：off-by-one 改 size + unlink 泄露 + House of Some + IO_FILE FSOP 执行 shellcode](binary-pwn-heap-note-offbyone-unlink-house-of-some-iofile.md) | verified | medium | 2026-11-06 |
| [run 线程 sleep 后 XOR 写块内容：主线程在窗口内 free，延迟 XOR 把可控 key 写进已释放块 fd 完成 tcache 投毒](binary-pwn-heap-thread-sleep-xor-uaf-tcache-fd-poison.md) | verified | high | 2026-12-14 |
| [scanf 数字解析触发内部 malloc(0x800)：固定大小堆题中强制 unsortedbin 排序的分配原语](binary-pwn-heap-scanf-scratch-buffer-malloc-sorting.md) | verified | high | 2026-11-06 |
| [size 校验前快照成越界偏移 + malloc 大块 mmap 紧邻 libc：字节覆写 stdout 泄露，3 字节写 exit_hook](binary-pwn-heap-mmap-near-libc-size-snapshot-stdout-leak-exit-hook.md) | verified | medium | 2026-12-13 |
| [smallcontainer：两段 off-by-null 伪造 prev_size/size 触发 unlink 与 chunk overlap，tcache 篡改 __free_hook 为 system](binary-pwn-heap-smallcontainer-offby-null-unlink-overlap-tcache-freehook.md) | verified | high | 2026-11-13 |
| [stdout 覆写+缓冲指针任意读写打 __malloc_hook：_flags 必须置 _IO_USER_LOCK(0x8000) 否则 printf 取锁自旋；%n 可经 __readonly_area→fopen 触发 malloc](binary-pwn-heap-stdout-buffer-ptr-malloc-hook-user-lock-flag.md) | verified | medium | 2026-12-15 |
| [stdout 部分覆写泄露 libc：改 _flags 与 _IO_write_base 低字节扩大输出窗口](binary-pwn-heap-stdout-partial-overwrite-libc-leak.md) | verified | high | 2026-11-05 |
| [strcmp 逐字节爆破 libc 指针：利用 NUL 截断与指针低字节左移泄露 main_arena](binary-pwn-heap-strcmp-bytewise-libc-pointer-leak.md) | verified | high | 2026-11-05 |
| [strcpy off-by-one 大-小-大夹心布局：0x70 块尾部写 prev_size=0x580 并清 0x600 块 PREV_INUSE，向后合并 unlink 0x510 unsorted 块后切割泄 main_arena，重切同址 0x70 块造双指针 tcache dup 打 __malloc_hook one_gadget](binary-pwn-heap-strcpy-offbyone-sandwich-prevsize-unlink-unsorted-leak-tcache-dup-mallochook-onegadget.md) | verified | medium | 2026-12-17 |
| [strdup 按 strlen 分配而 sizelist 记用户 size：edit 用大 size 写小 chunk 堆溢出，tcache 毒化 __free_hook](binary-pwn-heap-strdup-strlen-size-mismatch-edit-overflow-tcache-freehook.md) | verified | medium | 2026-12-13 |
| [tcache dup：tcache_put 几乎无检查，同一块 free 两次形成自环链表，两次 malloc 拿到同一块并改写 fd 指向 __free_hook，再 malloc 到 free_hook 写 system 并 free /bin/sh](binary-pwn-heap-tcache-dup-double-free-freehook-system.md) | verified | high | 2026-12-17 |
| [Tcache Extend：free 前改当前 chunk 自身 size 后以更大请求取回，用户区越过下一个 chunk 头部形成重叠](binary-pwn-heap-tcache-extend-self-size-overlap.md) | verified | high | 2026-11-14 |
| [Tcache House of Spirit：在可控内存伪造 size=0x40 的 fake chunk 直接 free，tcache_put 宽松检查后 malloc 取回栈上假块](binary-pwn-heap-tcache-house-of-spirit-stack-fake-chunk.md) | verified | high | 2026-11-14 |
| [tcache key 校验的另一绕过：off-by-null 改已释放 chunk 的 size 使其二次 free 落入另一 bin，double-free 扫描遍历错链表](binary-pwn-heap-tcache-key-size-bin-scan-bypass.md) | verified | high | 2026-12-13 |
| [tcache poisoning：借 UAF/越界写改已释放 tcache 块的 fd 为 __free_hook，两次 malloc 拿到 free_hook 写入 one_gadget/system，free 触发拿 shell](binary-pwn-heap-tcache-poisoning-fd-edit-freehook.md) | verified | high | 2026-12-17 |
| [Tcache Stashing Unlink Attack：calloc 触发 smallbin→tcache 批量搬运，篡改 bk 实现任意地址写 libc 指针与栈上 fake chunk 分配](binary-pwn-heap-tcache-stashing-unlink-calloc-stack-fake-chunk.md) | verified | high | 2026-11-08 |
| [Tcache Stashing Unlink 写 libc 指针覆盖阈值校验字段：绕过 tcache 计数「>6」与堆标志「>0x7f0000000000」门槛解锁后门](binary-pwn-heap-tcache-stashing-unlink-threshold-gate-backdoor.md) | verified | high | 2026-12-14 |
| [tcache struct attack：无泄露且分配受限时把 tcache_perthread_struct 本身分配出来，改写 counts 绕过 tcache、劫持 entries 打 stdout 泄 libc 与 free_hook](binary-pwn-heap-tcache-struct-attack-counts-entries-leakless.md) | verified | medium | 2026-12-14 |
| [tcache 投毒完整链（writemeabook）：OOB 扩 chunk size 造 overlap → 毒化已 free 块的 next 分配到 books 结构 → 改 GOT 泄 libc → environ 泄栈 → ROP ORW 过 seccomp](binary-pwn-heap-tcache-poisoning-oob-overlap-books-environ-rop-orw.md) | verified | high | 2026-11-14 |
| [tcache 毒化 _IO_list_all + House of Apple2（glibc 2.39）：堆块合并/UAF 泄堆后伪造 FILE 调 system](binary-pwn-heap-tcache-poison-io-list-all-house-of-apple2.md) | verified | medium | 2026-11-07 |
| [tcache/fastbin 取出 chunk 不清 next/fd：无 UAF 也能从申请出的块残留指针泄漏堆地址](binary-pwn-heap-no-uaf-heap-leak-tcache-fastbin-stale-fd.md) | verified | high | 2026-11-08 |
| [tcache_tear：2.27 tcache double free 毒化到 BSS name，伪造 0x501 large 范围假块 free 进 unsorted bin 借 Info 打印泄露 libc，再改 __free_hook 为 system](binary-pwn-heap-tcache-tear-bss-fake-large-unsorted-leak-freehook.md) | verified | medium | 2026-12-10 |
| [tinypad：off-by-null House of Einherjar 合并到 BSS 伪造 chunk，再用全局指针数组读 __environ 并把返回地址改成 one_gadget](binary-pwn-heap-tinypad-einherjar-bss-fake-chunk-environ-onegadget.md) | verified | medium | 2026-11-13 |
| [TSU+ 打 tcache_perthread_struct：smallbin bk 塞入堆内假 chunk，直接改写 tcache entries 绕过 safe-linking](binary-pwn-heap-tcache-stashing-unlink-plus-tcache-perthread-entries.md) | verified | high | 2026-11-06 |
| [UAF + unsorted 切割复用块取 main_arena 指针：两级 fastbin fd 部分覆写 stdout-0x43 泄露并打 __malloc_hook](binary-pwn-heap-uaf-unsorted-split-mainarena-fastbin-fd-stdout-malloc-hook.md) | verified | medium | 2026-12-14 |
| [UAF 函数指针劫持：释放后不置空，同大小分配复用旧块改写回调](binary-pwn-heap-uaf-function-pointer-hijack.md) | verified | high | 2026-11-05 |
| [UAF 悬空指针配合 unsorted bin 泄露 libc 基址](binary-pwn-heap-uaf-unsorted-bin-libc-leak.md) | verified | high | 2026-11-04 |
| [union 类型混淆把 long 当指针：任意地址读 + 任意地址 free，双份堆地址制造 tcache double free 覆写 __free_hook](binary-pwn-heap-union-type-confusion-arb-read-free-tcache-freehook.md) | verified | high | 2026-12-14 |
| [unsorted bin attack 二段遍历取伪块：bk 指向目标-0x10 且目标-8 放假 size，一次 malloc 同时写 main_arena 并返回目标地址](binary-pwn-heap-unsorted-bin-second-iteration-fake-chunk-arbitrary-alloc.md) | verified | medium | 2026-12-14 |
| [Unsorted Bin Attack 基础：控制 bk 使一次 malloc 把任意地址写成 main_arena 指针，改写全局变量触发后门（magic heap lab）](binary-pwn-heap-unsorted-bin-attack-arbitrary-address-write.md) | verified | high | 2026-11-14 |
| [unsorted bin attack 把 main_arena 指针写进 __free_hook-0x50 造出 p64(0x7f) 假 fastbin size：先劫 fastbin fd 再触发 unsorted 写入，最后 fastbin attack 改 __free_hook（避开会被清零的 _IO_stdfile_*_lock 区）](binary-pwn-heap-unsorted-bin-attack-freehook-0x50-fake-size-fastbin.md) | verified | medium | 2026-12-21 |
| [unsorted bin attack 把 main_arena.top 指针写入程序堆指针数组：借程序 edit 改写 top chunk 到 GOT，改 atoi 为 printf 泄 libc 再改 system](binary-pwn-heap-unsorted-bin-attack-main-arena-top-pointer-got-hijack.md) | verified | medium | 2026-12-14 |
| [unsorted bin attack 改写 _IO_2_1_stdin_._IO_buf_end 为 main_arena+0x58：下一次 scanf 从 _shortbuf 起大块读入覆盖 __malloc_hook 写 one_gadget](binary-pwn-heap-unsortedbin-attack-stdin-buf-end-scanf-malloc-hook-onegadget.md) | verified | medium | 2026-12-21 |
| [unsorted bin attack 放大 global_max_fast：BSS 假 fastbin 块覆盖 ptr 数组后改 __free_hook](binary-pwn-heap-unsorted-bin-global-max-fast-bss-fake-fastbin-free-hook.md) | verified | medium | 2026-11-06 |
| [UPX 加壳保留 RWX 段 + free 未置空指针 UAF：把 node 的 func_table 指针改到堆上伪造函数表，show 槽指向堆上 shellcode](binary-pwn-heap-upx-uaf-func-table-heap-shellcode.md) | verified | medium | 2026-12-16 |
| [vtable check 下 FSOP 补充变体：_IO_wstr_jumps 与 _IO_list_all->_chain->_chain 两次索引（堆仅 0x60 块时把 fake FILE 挂到 smallbin 0xb0）](binary-pwn-heap-fsop-io-wstr-jumps-double-chain-index.md) | verified | medium | 2026-12-15 |
| [vtable 校验下 FSOP：unsorted 遍历塞入 0x60 假 smallbin 当 fake FILE，_IO_list_all=main_arena+88 后 _chain 落到 smallbin[4]，vtable=_IO_wstrn_jumps+0x10-0x18 调 IO_wstr_finish 经 [fp+0xe8]=system 拿 shell](binary-pwn-heap-fsop-wstrn-jumps-wstr-finish-fake-smallbin.md) | verified | medium | 2026-12-21 |
| [Windows 2000 空表空闲链表 DWORD SHOOT：堆溢出改空闲块 flink/blink 任意写 4 字节，覆盖 PEB 的 RtlEnterCriticalSection 指针](binary-pwn-heap-windows-2000-dword-shoot-peb-rtlentercriticalsection.md) | verified | medium | 2026-12-18 |
| [Windows NT 堆 unlink：堆溢出改写空闲块 fd/bk 触发 HeapFree 合并，让全局指针自指并升级为任意读写](binary-pwn-heap-windows-nt-heap-unlink-fd-bk-pointer-self.md) | verified | high | 2026-12-14 |
| [Windows 堆溢出：异或解密 _HEAP_ENTRY 头拿任意读写，经 PEB/TEB 泄露栈地址 ROP（含 PEB 函数指针/UEF 覆盖）](binary-pwn-heap-windows-heap-entry-xor-decrypt-peb-teb-stack-rop.md) | verified | medium | 2026-11-20 |
| [XOR 编码堆指针 + lucky number 任意 free：strlen 空字节截断制造 note 重叠，泄露 PIE/heap/libc 后 one_gadget](binary-pwn-heap-xor-chunklist-lucky-number-arbitrary-free-uaf.md) | verified | medium | 2026-11-06 |
| [一次任意写常量放大 mp_.tcache_bins：大 chunk 进 tcache 后越界 entries 槽位落在可控相邻 chunk，覆盖为 __free_hook 再写 system](binary-pwn-heap-mp-tcache-bins-constant-write-oob-entries-freehook.md) | verified | high | 2026-12-13 |
| [一次性固定值任意写改写指针数组条目低字节：把 free 重定向到受控块内伪造 chunk，重叠后 tcache 毒化 __free_hook](binary-pwn-heap-one-shot-constant-write-pointer-lowbyte-fake-chunk-freehook.md) | verified | high | 2026-12-13 |
| [不可控 prev_size 的 off-by-null（glibc < 2.29）：清零缩小已释放大 chunk 的 size 并切割分配，借残留 prev_size 合并出覆盖内部已分配块的大 unsorted chunk](binary-pwn-heap-offby-null-shrink-split-merge-stale-prev-size.md) | verified | medium | 2026-12-13 |
| [事务快照结构未初始化：MULTI/EXEC/ABORT 组合的 UAF、任意 free 与任意读](binary-pwn-heap-uninitialized-tx-context-uaf-arbitrary-free-read.md) | verified | high | 2026-11-05 |
| [仅一次 free 的堆题：House of Orange 造 unsorted bin 泄 libc，再用这一次 free 做 fastbin 改 __malloc_hook 打 one_gadget](binary-pwn-heap-house-of-orange-single-free-fastbin-malloc-hook-onegadget.md) | verified | high | 2026-11-09 |
| [从后往前分割记录页的堆题：空闲检查少算头部可通过改块头 size 造溢出，tcache fd 毒化 _IO_list_all 打 House of Apple2](binary-pwn-heap-backward-alloc-size-check-overflow-tcache-io-list-all-apple2.md) | verified | high | 2026-12-10 |
| [任意 free 大缓冲后伪造 unsorted chunk 再切出 0x50 对象：覆盖 realloc 扩容块中的目标指针数组，把 edit/show 变成任意写与任意读](binary-pwn-heap-arbitrary-free-unsorted-carve-pointer-array-arb-rw.md) | verified | medium | 2026-12-13 |
| [任意单字节 NUL 写把 main_arena top 指针低字节清零，借 mmap 大块与 libc 固定偏移布局假 top（size=-1），House of Force 分配到 bss 后泄并改 GOT atoi→system](binary-pwn-heap-single-null-byte-top-pointer-house-of-force-bss-got.md) | verified | high | 2026-12-15 |
| [伪文件系统 off-by-null 触发 House of Einherjar：chunk 重叠后 largebin attack 改 _IO_list_all 转 wide FILE FSOP ORW](binary-pwn-heap-vfs-offby-null-einherjar-largebin-io-list-all-fsop.md) | verified | medium | 2026-11-06 |
| [伪造 unsorted bin chunk 释放时衔接 top chunk：用「下下个 chunk」的 PREV_INUSE=1 跳过 free 合并检查](binary-pwn-heap-fake-unsorted-chunk-prev-inuse-merge-bypass.md) | verified | medium | 2026-11-07 |
| [位图式堆管理器的负索引越界：ip/num 掩码使起始下标小于 base，退化成向前任意位写（清 P 位进 unsortedbin → tcache 劫持 GOT）](binary-pwn-heap-bitmap-negative-index-backward-arbitrary-bit-write.md) | verified | high | 2026-11-08 |
| [借 malloc_consolidate 在 malloc 路径触发 unlink：伪造 fastbin chunk 制造堆块重叠（glibc 2.29）](binary-pwn-heap-malloc-consolidate-unlink-overlapping-via-malloc.md) | verified | high | 2026-11-08 |
| [元数据数组相邻 + 索引上界 off-by-one：add 第 33 块时 size 低字节覆写 chunk_ptr[0] 最低字节，show 改读新地址泄露 heap base](binary-pwn-heap-metadata-array-offbyone-chunkptr-low-byte-heap-leak.md) | verified | high | 2026-11-08 |
| [全交互数据被 RC4 加密的堆题：客户端先实现同一 KSA/PRGA 才能泄 libc，再用 UAF 把 free_hook 改成 setcontext+53 迁栈执行 ORW](binary-pwn-heap-rc4-encrypted-io-uaf-freehook-setcontext-orw.md) | verified | high | 2026-11-09 |
| [全局释放标志 off-by-one 重置：read 5 字节进 char[4] 让同一块二次 free（菜单堆题）](binary-pwn-heap-global-freed-flag-offbyone-double-free.md) | verified | high | 2026-11-14 |
| [加密服务菜单堆题：create 先 malloc 结构体后校验加密方式，非法选项提前返回留下未初始化 struct（print_info 函数指针残留）；size=-1 令大小变 0，malloc(0)+fgets(0) 保留 unsorted bin 的 main_arena+88 泄露，再把 one_gadget 写进 unsorted 块伪造 struct 被 print_info 调用](binary-pwn-heap-invalid-option-uninit-struct-funcptr-unsorted-fake-onegadget.md) | verified | high | 2026-12-17 |
| [单向链表订单菜单堆题：remove_item 删 0 号清空 head/tail 不重赋、删尾 free(tail)、next 不清空、index 不校越界四处缺陷造成 UAF 并可越界 free order 结构体；24 字节 item 名无 NUL 泄 next_item 堆地址，view_order 的 printf(format) 格式串把 puts@got.plt 改成 one_gadget](binary-pwn-heap-singly-linked-list-remove-bugs-uaf-format-string-got-onegadget.md) | verified | medium | 2026-12-17 |
| [单字节 00 改写 stdin._IO_buf_base 低字节指向自身 _IO_buf_end 字段：扩大输入缓冲到 __malloc_hook+8 覆写 malloc_hook 接栈溢出 ROP](binary-pwn-heap-stdin-buf-base-nullbyte-redirect-malloc-hook.md) | verified | medium | 2026-12-15 |
| [单次 edit 同时完成 largebin attack 与假 IO 布置：把假 FILE 放在 ck2 上，攻击后申请走 ck1 使 _IO_list_all 落到 ck2，exit 触发 wide FILE ORW](binary-pwn-heap-single-edit-largebin-fake-io-ck2-scheduling.md) | verified | medium | 2026-12-13 |
| [单次任意地址写 00 扩大 stdin 输入缓冲区：覆盖 stdout FILE → puts _IO_sputn → house of emma/cat → setcontext ORW](binary-pwn-heap-nullbyte-stdin-buffer-expand-stdout-fsop.md) | verified | high | 2026-11-06 |
| [只能操作最新 chunk 的堆题：劫持 tcache_perthread_struct 批量布置 fake chunk，free_hook→setcontext+53（0x35，mov rsp,[rdi+0xa0]）迁栈执行 ORW](binary-pwn-heap-latest-chunk-only-tcache-perthread-setcontext-orw.md) | verified | high | 2026-11-09 |
| [只能申请 fastbin 大小时用耗尽 top chunk 触发 malloc_consolidate：fastbin 块被合并进 unsorted bin，借 UAF-Read 读出 main_arena 指针](binary-pwn-heap-topchunk-exhaustion-malloc-consolidate-fastbin-unsorted-libc-leak.md) | verified | high | 2026-11-08 |
| [只能读 0x60 ghost 块时不靠 fastbin 泄漏：free 0xb0 块与 top 合并、size 超 FASTBIN_CONSOLIDATION_THRESHOLD(0x10000) 触发 malloc_consolidate 把 ghost 归并进 unsorted bin，切割后 0x60 余块 fd/bk=main_arena，add_ghost 填 fd 后 printf 读出 libc](binary-pwn-heap-free-top-merge-malloc-consolidate-fastbin-unsorted-remainder-main-arena-leak.md) | verified | medium | 2026-12-21 |
| [同页 tcache 双 free 自异或恢复精确堆地址（safe-linking 免泄露）](binary-pwn-heap-safe-linking-self-xor-heap-address.md) | verified | high | 2026-11-04 |
| [固定大小 malloc 且无堆溢出的堆题（babyheap）：泄漏堆地址后 fastbin fd 指向堆内伪造 chunk 造错位重叠，改相邻 chunk size 为 0xa0 再伪造 chunk unlink 得任意写，unsorted 泄 libc 后 free_hook 打 onegadget](binary-pwn-heap-fixed-malloc-fastbin-misalign-overlap-unlink-freehook-onegadget.md) | verified | medium | 2026-12-15 |
| [堆 off-by-one NUL 清零指针低字节指向伪造 book 结构体：字段劫持另一条记录得任意读写，mmap 大块固定偏移泄 libc 后改 __free_hook 为 one_gadget](binary-pwn-heap-offbyone-nul-pointer-lowbyte-fake-struct-arb-rw-onegadget.md) | verified | medium | 2026-12-15 |
| [堆 UAF 结构体复用：free 顺序让 user 结构体被重分配为密码缓冲区，改写 data 指针实现任意读写](binary-pwn-heap-uaf-struct-reuse-data-pointer.md) | verified | high | 2026-11-05 |
| [堆块头部内嵌 {show,destroy} 函数指针表 + 菜单 getchar-'a' 无下界：输入 '^' 让菜单返回负数下标，越界调用上一块 data 末尾 4 字节作函数指针；堆合并重叠后把该槽依次填 printf（%1063$p 泄 libc）和 system + /bin/sh](binary-pwn-heap-funcptr-prefix-chunk-negative-menu-index-printf-leak-system.md) | verified | medium | 2026-12-18 |
| [堆溢出 + unsafe unlink 检查自指绕过（bamboobox）：change 按用户新长度覆写相邻 chunk 头伪造 chunk，free 触发 unlink 把全局 itemlist 指针改成 ptr-0x18，读 atoi@got 泄露后写 onegadget](binary-pwn-heap-bamboobox-change-overflow-unlink-global-ptr-got-onegadget.md) | verified | medium | 2026-12-15 |
| [堆溢出改结构体指针字段转任意地址写：跨块覆盖 i2->name 指向 printf@GOT 再写入 winner](binary-pwn-heap-pointer-field-overwrite-arbitrary-write-got.md) | verified | high | 2026-12-11 |
| [堆溢出覆盖相邻块函数指针：无界 strcpy 写穿 data.name 改 fp 指向 winner](binary-pwn-heap-adjacent-chunk-funcptr-overwrite.md) | verified | high | 2026-12-11 |
| [堆题/任意写场景 exit_hook one_gadget：负 size 邻接 libc 映射泄露 + 逐字节改写 _rtld_global](binary-pwn-heap-exit-hook-onegadget-negative-size-arbitrary-write.md) | verified | high | 2026-11-08 |
| [复制功能仅校验单侧在用：UAF 读取泄露 libc + 向已释放 tcache chunk 写 fd 毒化 __free_hook](binary-pwn-heap-copy-paste-single-side-inuse-uaf-tcache-poison-freehook.md) | verified | high | 2026-12-11 |
| [多线程堆 edit 的快照 TOCTOU：取 size 后 sleep 再按旧尺寸 strncpy，free+重分配同一索引造成旧尺寸溢出](binary-pwn-heap-race-edit-stale-size-strncpy-overflow.md) | verified | high | 2026-12-13 |
| [奇数槽位交换循环 i == n-1-i 双重 free（glibc 2.27 tcache 无检测）→ 毒化 tcache 到 .data 菜单指针表 → 借菜单 puts 打印 GOT 泄 libc → __free_hook=system 后 free("/bin/sh")](binary-pwn-heap-odd-slot-swap-double-free-tcache-poison-menu-got-leak-freehook-system.md) | draft | high | 2026-12-25 |
| [定长 0x100 堆块 null-byte-one：交错 free 形成 7 进 tcache 3 进 unsorted，借 tcache 预填充残留的 unsorted fd/bk 通过 unlink 检查合并重叠，双指针 tcache dup 打 __free_hook one_gadget](binary-pwn-heap-nullbyte-unsorted-tcache-stash-unlink-overlap-dup-freehook-onegadget.md) | verified | medium | 2026-12-17 |
| [已知 AES key 但 add 只给 0x30 且分配被锁在堆内时：连续伪造 largebin chunk 打 _IO_list_all → House of Apple2（_IO_wfile_jumps-0x40 + setcontext+61）做 ORW](binary-pwn-heap-aes-key-known-then-largebin-io-list-all-house-of-apple2-orw.md) | verified | medium | 2026-11-09 |
| [循环双向链表 delete 唯一节点仍走断链分支：current 悬空后 edit 缺 count 检查形成 UAF 写](binary-pwn-heap-circular-dlist-delete-count1-uaf.md) | verified | high | 2026-11-06 |
| [指针数组 idx 无上限 + mmap/堆固定偏移：把受控缓冲区中的 qword 当 chunk_ptr[idx]，实现任意地址写任意值并打 stderr FSOP](binary-pwn-heap-unbounded-idx-pointer-array-mmap-fixed-offset-arbitrary-write.md) | verified | high | 2026-11-08 |
| [换行符 off-by-one：size 差 0xA 多写 1 字节，清 PREV_INUSE 造 unsorted bin 重叠泄露](binary-pwn-heap-newline-size-diff-0xa-offbyone-prev-inuse-overlap.md) | verified | medium | 2026-11-06 |
| [改写 stdin FILE 缓冲边界 _IO_buf_end/_IO_buf_base：把下一次输入变成指向已知地址区间的大块连续写](binary-pwn-heap-stdin-buffer-bound-expand-bulk-write.md) | verified | high | 2026-12-14 |
| [放大 global_max_fast 后用大 chunk 使 fastbinsY 数组越界写堆地址：unsorted bin attack 覆写阈值，按 size=(target-(main_arena+8))/8*0x10+0x20 选块命中 stdout/_IO_list_all/__free_hook](binary-pwn-heap-global-max-fast-fastbinsy-oob-heap-addr-write-stdout-leak-free-hook.md) | verified | medium | 2026-12-16 |
| [无 exit 可用的堆题：置零 stderr vtable 触发 malloc_assert→_IO_vtable_check→_dl_addr，劫持 _rtld_global 锁函数指针](binary-pwn-heap-vtable-check-dl-addr-rtld-lock-hijack.md) | verified | medium | 2026-12-13 |
| [无 free 且 hook 不可用的 2.27 堆题：House of Orange 泄 libc + Force 负向申请到 tcache 头，毒化 _IO_list_all 并用 libc 邻接 mmap 大块布置 Apple2 fake FILE](binary-pwn-heap-nofree-orange-force-tcache-io-list-all-apple2-libc-adjacent-mmap.md) | verified | medium | 2026-12-13 |
| [无 free 的经典 House of Orange：堆溢出改 top chunk size 经 sysmalloc 造 unsorted bin，unsorted bin attack 劫持 _IO_list_all 走 FSOP 调 system](binary-pwn-heap-house-of-orange-topchunk-fsop-io-list-all-system.md) | verified | high | 2026-11-14 |
| [无 free/无 exit/只能操作最新 chunk 的 2.35 堆题全链：House of Orange 泄堆 → mmap 溢出劫持 TLS tcache 任意分配泄 libc → 改 top size 触发 __malloc_assert + 伪造 stderr 走 House of Obstack 调 system](binary-pwn-heap-glibc235-nofree-noexit-orange-mmap-tcache-kiwi-obstack-system.md) | verified | high | 2026-12-13 |
| [无 heap 泄露的 House of Apple2：largebin attack 把 fake FILE 块地址写进 _IO_list_all，_wide_data 放已知 mmap 区域](binary-pwn-heap-house-of-apple2-known-mmap-wide-data-no-heap-leak.md) | verified | medium | 2026-12-13 |
| [无 leak fastbin dup：0x38 块 double free 造 A→B→A，fd 改到 0x60203a 靠 GOT 表里的 0x40 字节当假块 size 分配到 GOT，覆写 5 个 GOT 项为后门地址](binary-pwn-heap-fastbin-dup-got-0x40-byte-fake-size-got-backdoor.md) | verified | medium | 2026-12-19 |
| [无 show 且只能申请 fastbin 大小：伪造 0xd1 unsorted 块与 fastbin 块重叠把 main_arena 指针写进 fd，部分覆写 stdout 泄露后再打 __malloc_hook](binary-pwn-heap-no-show-fastbin-unsorted-overlap-stdout-bruteforce-malloc-hook.md) | verified | medium | 2026-11-08 |
| [无 show 但全局 name 可写可打印：fastbin dup 把 BSS 假块取出后改 size 伪造 unsorted 块，free 后借 printf(name) 泄露 libc 并打 __malloc_hook](binary-pwn-heap-bss-name-fake-chunk-unsorted-leak-malloc-hook.md) | verified | high | 2026-12-10 |
| [无 show 函数 + UAF 的 0x100 堆题（silent2）：free 两块后申请 0x210 大块回填并构造两个 fake chunk，double free 触发 unlink 改全局指针，free@got 写 system 后 free /bin/sh 块起 shell](binary-pwn-heap-silent2-no-show-uaf-large-chunk-overlap-unlink-freegot-system.md) | verified | medium | 2026-12-15 |
| [无 show 功能时的替代泄露：未初始化栈缓冲区 + read 不补 NUL 打出 libc 指针，再用 UAF 写 tcache fd 打 __malloc_hook](binary-pwn-heap-uninit-stack-buffer-leak-tcache-dup-malloc-hook.md) | verified | high | 2026-11-08 |
| [无 show 堆题：largebin attack 预置 bk + tcache stashing unlink 将固定 mmap 地址塞入 tcache](binary-pwn-heap-tcache-stashing-unlink-largebin-fake-chunk-arbitrary-write.md) | verified | high | 2026-11-06 |
| [无 show 的 off-by-one 堆题：fastbin 重叠 + stdin FILE(0xfbad2887) 泄露 libc，fastbin 打 __free_hook 接 setcontext+53 SROP，mprotect 后 jmp rsp 执行 ORW shellcode](binary-pwn-heap-offbyone-no-show-stdin-fsop-freehook-setcontext-srop-orw.md) | verified | medium | 2026-12-14 |
| [无 UAF 的堆题：edit 溢出改写相邻块 size 造 chunk 重叠泄露 libc，再由二次释放同址把 free_hook 写成 system](binary-pwn-heap-size-field-overlap-freehook-after-free-reuse.md) | draft | high | 2026-11-09 |
| [无泄露 UAF 堆题：fastbin 错位借 libc 指针 0x7f 高字节当合法 size 拿 BSS 假块改写全局指针表，BSS 伪造 _IO_FILE_plus 与 vtable（槽全填程序后门）后覆写全局 stdout 指针，printf 触发拿 shell](binary-pwn-heap-leakless-uaf-fastbin-bss-fake-iofile-vtable-stdout-hijack.md) | verified | medium | 2026-12-20 |
| [无泄露堆题（glibc 2.23、禁 fastbin）：off-by-null 清 size 低字节两次缩块 overlapping，largebin attack 伪造 bk/bk_nextsize 让 malloc 返回固定 mmap 区 0xabcd00f0，覆写 0xabcd0100 的 0x30 随机字节过 memcmp backdoor](binary-pwn-heap-offby-null-largebin-attack-mmap-random-memcmp-backdoor.md) | verified | medium | 2026-12-16 |
| [有 show 但只能读到代码段地址的 off-by-one 堆题：叠块 + tcache 打 _IO_2_1_stdout_ 泄 libc，再改 __free_hook 走 setcontext + mprotect 执行 ORW shellcode](binary-pwn-heap-offbyone-show-codebase-stdout-leak-freehook-mprotect-orw.md) | verified | high | 2026-11-08 |
| [未初始化 WebSocket session + 负 frag_len 下写：伪造堆头进 tcache 并覆盖 session 做 AAR/AAW](binary-pwn-heap-uninitialized-session-negative-fraglen-tcache.md) | verified | high | 2026-11-06 |
| [构造两个 unsorted bin 互链泄 heap：在 |unsorted bin 0xb0|heap 1|unsorted bin 0x60|heap 2|top| 布局里后 free 的 0xb0 块让 0x60 块的 bk 指向上方堆上 unsorted 块，add_ghost 分到该 0x60 块写非零数据顶掉 fd 后 printf 读出堆地址](binary-pwn-heap-two-unsorted-bin-double-link-bk-heap-leak.md) | verified | medium | 2026-12-21 |
| [溢出覆盖全局 stdout 指针指向伪造 _IO_FILE 绕过 vtable 改写检测：程序把原 _IO_file_jumps 写回伪造结构，借 _IO_write_base/_IO_write_ptr 经 _printf_chk 泄 libc 并写 __malloc_hook 为 one_gadget](binary-pwn-heap-stdout-overflow-fake-iofile-vtable-restore-writebase-malloc-hook-onegadget.md) | verified | medium | 2026-12-19 |
| [用 environ 作 libc↔栈地址桥：泄露 environ 得栈地址 + 固定偏移定位函数 epilogue 的 rsp，再用任意地址写覆盖返回地址劫持控制流](binary-pwn-heap-environ-leak-fixed-offset-stack-hijack.md) | verified | high | 2026-11-09 |
| [用 realloc 的边界语义当原语：size 自选 → size=0 等价 free 造 unsorted bin 泄 libc，再靠 2.27 tcache 无 double-free 检查把 free_hook 写成 system](binary-pwn-heap-realloc-size0-free-tcache-dup-freehook.md) | verified | high | 2026-11-09 |
| [申请大于 mp_.mmap_threshold 的块使映射紧邻 libc，堆溢出跨入 TLS 改写 tcache 指针指向堆上伪造的 tcache_perthread_struct，在无 free 程序里获得任意地址分配](binary-pwn-heap-mmap-threshold-tls-tcache-pointer-hijack.md) | verified | high | 2026-12-13 |
| [盲打堆区 off-by-one：scanf 尾部 NUL 与超长写入伪造记录结构，取得任意读写 dump 内存后覆写 free_hook](binary-pwn-heap-blind-offbyone-forged-record-arbitrary-rw-dump.md) | verified | medium | 2026-12-14 |
| [笔记堆题：add 只申请 0x1c 却在 edit 里按 0x28 校验并 memcpy 0x20，溢出覆写下一块 chunk 的函数指针为 backdoor](binary-pwn-heap-alloc-0x1c-edit-limit-0x28-chunk-funcptr-backdoor.md) | verified | medium | 2026-11-08 |
| [笔记长度设为 0 触发读取循环 size-1 无符号下溢：编辑时逐字节读到分隔符造成堆溢出，伪造 chunk unlink 改全局指针打 GOT](binary-pwn-heap-size-zero-underflow-read-loop-unlink-got.md) | verified | high | 2026-12-14 |
| [结构体+数据块双分配菜单堆题：edit 按 size+1 写入改大结构体 chunk，free 后 fastbin 交换使新数据块覆盖新结构体指针指向 free@got，泄露并改 GOT 为 system](binary-pwn-heap-offbyone-size-extend-fastbin-struct-data-swap-freegot-system.md) | verified | high | 2026-12-14 |
| [自减原语把零字节 0x00 翻成 0xff：绕过 %s 零字节截断泄露 unsorted bin 的 main_arena 地址](binary-pwn-heap-decrement-null-byte-main-arena-libc-leak.md) | verified | medium | 2026-12-14 |
| [自定义 arena 的 double free 到任意地址分配：cookie 编码 freelist 与 stale 指针](binary-pwn-heap-custom-arena-double-free-cookie-arbitrary-alloc.md) | verified | high | 2026-11-05 |
| [自定义哈希表 abs(INT_MIN)%62 得负下标：bitmaps 与 entries 数组负索引重合，bitmap 预言机泄露堆地址并伪造 entry 打通 __malloc_hook](binary-pwn-heap-abs-intmin-negative-index-bitmap-entries-overlap.md) | verified | medium | 2026-12-20 |
| [自定义堆管理器数组越界 + next 指针任意分配：栈上伪造 chunk 构造 ORW ROP](binary-pwn-heap-custom-manager-array-overflow-next-pointer-stack-chunk-orw.md) | verified | high | 2026-11-07 |
| [自定义堆管理器负数长度整数溢出：对齐后极小 chunk 被超长写入覆盖，构造任意读写](binary-pwn-heap-custom-allocator-negative-size-alignment-overflow.md) | verified | high | 2026-11-06 |
| [自实现 pmalloc/pfree 库无合适 bin 仍返回堆块：负 size 边界绕过造成超长越界写，恢复伪随机加密表后 fastbin 投毒 _IO_list_all 走 House of Cat](binary-pwn-heap-custom-pmalloc-nofit-negative-size-fastbin-io-list-all-house-of-cat.md) | verified | high | 2026-12-13 |
| [菜单堆 128 字节栈读入 + 负下标槽对齐：getint 的 getline(&nptr,128) 把 p64(addr) 写进指针数组的 -16 槽，show(-16) 打印 *(addr) 成任意地址读、delete(-16) free(addr) 成任意 free](binary-pwn-heap-menu-getint-stack-write-negative-index-arb-read-free.md) | verified | high | 2026-12-20 |
| [菜单堆 show 负索引越界读：借 .bss 自指针泄 PIE，借 unsorted 大块分割残留泄 libc 与 heap](binary-pwn-heap-menu-negative-index-show-leak.md) | verified | high | 2026-12-13 |
| [菜单类型/下标校验只提示不退出：跨类型数组越界把相邻 chunklist/sizelist 当本类型指针与大小，造超大 heap 写后 tcache 毒化](binary-pwn-heap-menu-type-index-check-no-exit-cross-array-oob.md) | verified | medium | 2026-12-13 |
| [菜单题 math 函数指针表下标无界检查：用户输入 v1 越界读 &funcs+12 命中相邻全局 name/power 堆指针，NX 关闭直接 ret2shellcode](binary-pwn-heap-math-funcptr-table-oob-index-adjacent-global-pointer-shellcode.md) | verified | medium | 2026-12-19 |
| [覆盖 libc stdout 指针指向 mmap 上伪造 _IO_2_1_stdout：字段沿用残留 libc 指针改低 2 字节（1/16），菜单打印即泄 libc](binary-pwn-heap-stdout-pointer-overwrite-fake-iofile-mmap-leak.md) | verified | medium | 2026-12-16 |
| [订单合并菜单堆题：改大已释放块 size 令合并大分配与格式化字符串缓冲重叠，借复制别名把 format 串写进第三块缓冲，fini_array 重启泄 libc 后 one_gadget 写返回地址](binary-pwn-heap-chunk-extend-freed-order-overlap-format-string-fini-restart-onegadget.md) | verified | medium | 2026-12-14 |
| [负数 size 绕过长度检查导致 malloc 失败：保留悬垂指针的 UAF 与大堆 house of cat ORW](binary-pwn-heap-negative-size-malloc-failure-stale-pointer-house-of-cat.md) | verified | high | 2026-11-06 |
| [键输入 realloc 倍增 + off-by-null 伪造 prev_size 后向合并造 chunk overlap，fastbin 错位伪造 0x7f 覆写 __realloc_hook 为 system](binary-pwn-heap-key-realloc-offbyone-overlap-fastbin-realloc-hook-system.md) | verified | medium | 2026-12-14 |
| [高版本 glibc FSOP 任意地址读写：fake IO_FILE 读链 + House of Some 经 _wide_vtable=_IO_file_jumps-0x48 走到 _IO_SYSREAD 写](binary-pwn-heap-fsop-house-of-some-arbitrary-read-write.md) | verified | high | 2026-11-06 |
| [高版本 glibc off-by-null：不泄露堆地址，借 unsorted/largebin 链表指针天然落位伪造 fake chunk 的 fd/bk，再用单字节清零（0x…20→0x…00）把双向指针挪到 fake chunk 上完成 unlink 与堆块重叠](binary-pwn-heap-offby-null-high-glibc-bin-ptr-fake-chunk-unlink-overlap.md) | verified | high | 2026-12-13 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
