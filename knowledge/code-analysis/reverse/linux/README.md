# Linux 逆向

## 这层是什么

ELF、内核模块、系统调用与调试。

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
| [45 字节最小 ELF 可执行文件构造：ELF 头与程序头表重叠 + 装载器忽略字段/零填充，4KB 编译产物压到 45B](code-analysis-reverse-linux-tiny-elf-45-byte-overlap.md) | verified | high | 2026-11-11 |
| [C++ STL 容器内存布局与反汇编识别：string SSO、vector 三指针、map 红黑树、unordered_map 桶数组](code-analysis-reverse-linux-cpp-stl-container-layout-disassembly.md) | verified | high | 2026-11-06 |
| [C++ 类逆向识别：this 指针（rdi/rcx）+ 构造/析构都写 this 首字段虚表指针，虚表 xref 定位构造析构，vtable[-1] 取 RTTI](code-analysis-reverse-linux-cpp-class-this-vptr-ctor-dtor-rtti-identification.md) | verified | high | 2026-12-16 |
| [C++ 虚继承菱形继承布局与虚函数 thunk：B/C 只存指向公共 A 子对象的偏移，g++ 下 D 对象在 0/16/32 处有三个 vptr，A 虚表槽为 virtual thunk to D::function](code-analysis-reverse-linux-cpp-virtual-inheritance-diamond-vtable-thunk.md) | verified | high | 2026-12-16 |
| [copy_from_user 源码链：access_ok → _copy_from_user → get_user_asm（STAC/CLAC）→ 异常表与页缺失](code-analysis-reverse-linux-copy-from-user-stac-clac-access-ok.md) | verified | high | 2026-11-09 |
| [ELF data 段感染寄生：寄生代码追加到 DATA 段尾（.bss 前），e_entry 指过去、DATA 的 p_filesz/p_memsz 增长、e_shoff 与 .bss 及后续节 sh_offset 顺移，NX 下给 DATA 加 PF_X，伪节头防 strip](code-analysis-reverse-linux-elf-data-segment-parasite-infection.md) | verified | high | 2026-12-15 |
| [ELF DT_NEEDED 依赖注入：改 libUE4.so 动态段把外挂 so 设为依赖，linker 加载主库时自动加载并执行其 init_array](code-analysis-reverse-linux-elf-dt-needed-dependency-autoload.md) | verified | high | 2026-12-10 |
| [ELF PT_NOTE 转 PT_LOAD 段劫持：在 program header 中植入 R+X shellcode 并改入口](code-analysis-reverse-linux-elf-pt-note-to-load-injection.md) | verified | high | 2026-11-05 |
| [ELF section header 清零仍可执行：双索引脱节造成的静态分析盲区](code-analysis-reverse-linux-elf-section-header-zeroing.md) | verified | high | 2026-11-05 |
| [ELF TEXT 段 Silvio 填充感染：在 text 段尾插入寄生代码并补齐整页（PAGE_SIZE），e_entry 指向该处、text 的 p_filesz/p_memsz 只增寄生代码长度、e_shoff 与后续 phdr p_offset / shdr sh_offset 顺移 PAGE_SIZE，寄生代码跳回原入口](code-analysis-reverse-linux-elf-text-padding-silvio-page-shift-parasite-infection.md) | verified | high | 2026-12-16 |
| [ELF TEXT 段填充寄生：代码洞注入 + PT_NOTE 改 PT_LOAD 且文件大小不变](code-analysis-reverse-linux-elf-text-padding-parasite-file-size-invariant.md) | verified | high | 2026-11-05 |
| [ELF 文件体积膨胀规避 HIDS 样本上报：末尾追加、稀疏文件、debugfs 伪造 inode 大小与节区填充](code-analysis-reverse-linux-elf-size-inflation-hids-upload-evasion.md) | verified | medium | 2026-11-17 |
| [ELF 病毒寄生代码独立化：IP 相对自定位（get_eip 取址）与 -nostdlib 编译、int 0x80 系统调用宏替代 libc、字符串放栈上避免 .rodata 引用，入口指向寄生代码后 push imm32;ret 回跳原入口](code-analysis-reverse-linux-elf-parasite-position-independent-syscall-design.md) | verified | medium | 2026-12-21 |
| [ELF 逆向 TEXT 段感染：把可执行 PT_LOAD 的 p_vaddr/p_paddr 向低地址扩一页、p_filesz/p_memsz+0x1000，在段首 Ehdr 后插寄生代码、e_entry 改为新段基址+sizeof(Ehdr)，其余 phdr/节头偏移统一 +0x1000](code-analysis-reverse-linux-elf-reverse-text-segment-parasite-infection.md) | verified | medium | 2026-12-15 |
| [IFUNC 重定向：同名 IFUNC 符号注入与加载期 resolver 执行](code-analysis-reverse-linux-ifunc-symbol-hijack-resolver.md) | verified | high | 2026-11-05 |
| [Linux 5.x x86_64 内核模块 hook 系统调用：kallsyms_lookup_name 或 MSR_LSTAR→entry_SYSCALL_64→do_syscall_64 特征码定位 sys_call_table，改 PTE 去写保护后替换表项](code-analysis-reverse-linux-syscall-table-kernel-module-hook.md) | verified | high | 2026-12-14 |
| [Linux ELF 自劫持 read@GOT：AT_PHDR 解析动态段 + mmap + memfrob(XOR 42) 注入解密逻辑](code-analysis-reverse-linux-elf-self-got-read-memfrob-hijack.md) | verified | high | 2026-11-07 |
| [Linux 勒索样本全盘加密：遍历 16 个目录、每文件随机 3 个 3DES 密钥、4096 字节分块 ECB 加密，跳过 grub 启动文件](code-analysis-reverse-linux-ransomware-3des-per-file-key-4096-block-encrypt.md) | verified | medium | 2026-12-22 |
| [Linux 勒索样本篡改 GRUB 启动菜单投放勒索信息：写 /etc/grub.d/40_custom、删除其余 grub.d 脚本并 update-grub，旧系统改 menu.lst/loader.rc](code-analysis-reverse-linux-ransomware-grub-menu-40custom-update-grub.md) | verified | medium | 2026-12-22 |
| [Linux 恶意内核模块按 secret_ 前缀隐藏文件：lsmod/dmesg 定位与原始文件系统枚举](code-analysis-reverse-linux-lkm-prefix-file-hiding.md) | verified | low | 2026-11-06 |
| [Linux 系统调用用户态到内核态全链路：glibc write 包装 → syscall(0F 05) → IA32_LSTAR → sys_write 实现](code-analysis-reverse-linux-syscall-user-kernel-entry-chain.md) | verified | high | 2026-11-09 |
| [load-elf 黑盒执行目标 so 内部轮函数：patch 阻断字节为 ret，按单位位差分判定 XOR/循环移位/位交换并还原逐字节加密](code-analysis-reverse-linux-load-elf-blackbox-round-transform.md) | verified | high | 2026-12-10 |
| [protobuf-c 描述符逆向：从 stripped ELF 恢复 .proto 与 pb2](code-analysis-reverse-linux-protobuf-c-descriptor-recovery.md) | verified | high | 2026-11-05 |
| [ptrace 运行时 hook 与 so 注入：attach 已运行进程，link_map 解析符号、__libc_dlopen_mode 注入 hook.so 后改 GOT](code-analysis-reverse-linux-ptrace-runtime-got-hook-so-injection.md) | verified | high | 2026-12-14 |
| [XorDDoS C2 配置串还原：memmove(unk_80B0EE8,512) → encrypt_code(512) → 按 '|' 切分 host:port；IDA 动态调试在 encrypt_code 返回后读到 '|jun6.f3322.net:9986'](code-analysis-reverse-linux-xorddos-remotestr-encrypt-code-c2-decrypt.md) | verified | medium | 2026-12-21 |
| [改写运行中 C 进程堆内字符串：/proc/<pid>/maps 取 [heap] 区间 → /proc/<pid>/mem seek 读堆、index 找串并覆写等长 ASCII 串（strdup/malloc 的串落在 [heap]，偏移 = 串地址 - 堆起始，需 root）](code-analysis-reverse-linux-proc-pid-mem-heap-c-string-overwrite.md) | verified | high | 2026-12-21 |
| [改写运行中 Python 3 进程的 bytes 字符串：/proc/<pid>/maps 枚举全部 rw 段 + /proc/<pid>/mem 原地搜索替换，PyBytesObject 数据 ob_sval 内联在对象地址+0x20（对象在 pymalloc 匿名映射段而非 [heap]/[stack]，id() 直接给对象地址）](code-analysis-reverse-linux-proc-pid-mem-python-bytes-string-rewrite.md) | verified | high | 2026-12-21 |
| [篡改 ELF .note.gnu.property 改变依赖该 note 的 IFUNC 分派](code-analysis-reverse-linux-elf-note-ifunc-policy-tamper.md) | verified | high | 2026-11-05 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
