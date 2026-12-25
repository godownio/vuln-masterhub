---
id: binary-pwn-kernel-ksymtab-kstrtab-string-scan-data-symbol-locate
title: 无 vmlinux 偏移时运行时定位内核导出数据符号：任意读扫描 __kstrtab 符号名串，按 kernel_symbol 32 位 name_offset 的"谁指向我"相对关系反查 __ksymtab 条目得 value_offset
type: scenario
domain: binary
path: binary/pwn/kernel
technique: kstrtab-string-scan-ksymtab-prel32-offset-match-symbol-locate
tags:
- linux-kernel
- pwn
- kernel-symbol
- ksymtab
- kstrtab
- kaslr-bypass
- arbitrary-read
- exploit-post
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1190
  verified_at: '2026-12-13T21:43:10+08:00'
  notes: 已对照原文全文与2张图片核对：kstrtab字符串扫描与ksymtab相对偏移换算和gdb输出一致；目标符号须为导出符号
url: /docs/binary/pwn/kernel/binary-pwn-kernel-ksymtab-kstrtab-string-scan-data-symbol-locate/
draft: false
kb_aliases:
- __ksymtab
- __kstrtab
- kstrtab_init_pid_ns
- ksymtab_init_pid_ns
- kernel_symbol
- PREL32 相对偏移
- name_offset
- value_offset
- 无符号表定位内核符号
- 运行时扫描内核符号
---

## 一句话结论

已有内核任意读、但缺少目标版本 vmlinux/kallsyms（或不愿依赖编译期固定偏移）时，可以先在镜像可读范围内扫描导出符号的名字字符串（如 `init_pid_ns`，位于 `__kstrtab_*` 字符串区）得到其地址 S；再按 4 字节步进扫描候选地址 A，验证 `A + (int64)(int32)*(u32*)A == S`——因为开启 `CONFIG_HAVE_ARCH_PREL32_RELOCATIONS` 的 64 位内核里 `struct kernel_symbol` 的 `name_offset` 是相对自身字段地址的 32 位偏移，满足该等式的 A 即某条目 `name_offset` 字段，`entry = A - 4`；读 `entry` 处的 `value_offset` 并按同样规则加回即得符号地址。用这条办法可在运行时恢复 `init_pid_ns` 等导出数据符号，接入 task_struct/cred 提权链。

## 原理

- **__ksymtab 条目格式**：现代 x86-64 内核开启 `CONFIG_HAVE_ARCH_PREL32_RELOCATIONS` 时，`struct kernel_symbol { int value_offset; int name_offset; int namespace_offset; }` 三个字段都是相对**各自字段地址**的 32 位 PC 相对偏移：符号地址 = `(unsigned long)&sym->value_offset + sym->value_offset`；名字地址 = `(unsigned long)&sym->name_offset + sym->name_offset`。导出符号的 `__ksymtab_<name>` 条目在 `__ksymtab` 段，名字字符串在紧随的 `__ksymtab_strings`（`__kstrtab_*`）中。
- **"谁指向我"反查**：字符串内容已知，任意读下先搜到字符串地址 S；`name_offset` 字段位于 `entry+4`，且字符串地址 = `(entry+4) + name_offset`。于是对任意 4 字节对齐地址 A 读 32 位 W，若 `A + (int64)(int32)W == S` 成立，则 A 就是 `name_offset` 字段地址，`entry = A - 4`；无需知道 `__ksymtab` 段的起始偏移，等式本身就是自校验。
- **取符号地址**：读出 `entry` 处的 `value_offset`，`sym = entry + (int64)(int32)value_offset`。`value_offset` 也是相对自身字段（即 entry 起点）的偏移，所以加回的是 entry 而不是 entry+0 之外的位置。探针内核调试实例：`__ksymtab_init_pid_ns = 0xffffffff822f2578`，头两字为 `0x001527c8`（value_offset）与 `0x0000a1f9`（name_offset）；`0xffffffff822f257c + 0xa1f9 = 0xffffffff822fc775` 即 `__kstrtab_init_pid_ns`，`0xffffffff822f2578 + 0x1527c8 = 0xffffffff82444d40` 即 `init_pid_ns`，两个字段都遵循"字段自身地址 + 偏移"。
- **误命中排除**：同一字符串可能出现在 BTF、printk 格式串或其它名字表里。校验手段：命中条目的 `value_offset` 加回后应落在内核数据段（KASLR 平移后的 `0xffffffff8...` 区间，`init_pid_ns` 在 `.data`/`.bss` 而非代码段）；可再解引用数据符号做语义校验（例如 `init_pid_ns` 的 `idr_base` 应为 0、`xa_head` 应是 canonical 内核堆指针）；`namespace_offset` 一般指向 `__kstrtabns_*` 或为合理偏移，也可作为辅助判据。
- **为什么要运行时扫描**：kernel base 泄露只给镜像起点；没有同版本 vmlinux 或想跨编译偏移复用时，数据符号没有函数序言可供特征扫描，而 `__ksymtab` 是内核自身为模块解析导出符号维护的可靠元数据。字符串扫描 + 相对偏移匹配只依赖两段结构布局，不依赖符号表内容。
- **性能与安全边界**：4 字节粒度任意读下全镜像扫描很慢，应先按首 4 字节值过滤（如 `"init"` 小端为 `0x74696e69`），命中后再读完整串与结尾 NUL；扫描区间以已泄露的 kernel base 为锚。若任意读实现读到无效地址会 oops（例如伪造 `map->btf` 后触发 `BPF_OBJ_GET_INFO_BY_FD`），需把扫描限制在内核镜像映射范围内。

## 触发条件

- 已有任意内核读取原语（可 4 字节粒度即可，如 `bpf_map->btf` 伪造路径）；以及后续利用所需的任意写。
- 已知内核镜像的大致起始地址/可读范围（如通过 `array_map_ops` 等导出数据指针减去固定偏移得到 kernel base），用于限定扫描区间。
- 目标符号必须通过 `EXPORT_SYMBOL`/`EXPORT_SYMBOL_GPL` 导出（`init_pid_ns`、`init_cred` 等常用数据符号均有条目）；被内核裁剪掉的符号没有条目。
- 内核为 `CONFIG_HAVE_ARCH_PREL32_RELOCATIONS` 的 32 位偏移格式（现代 x86-64 默认）；若为老式绝对地址布局 `struct kernel_symbol { unsigned long value; const char *name; }`，则改为按 8 字节指针直接读取。
- 目标内核未因 LTO/裁剪把字符串或条目放到不可读区域（正常镜像内均可读）。

## 利用步骤

1. 通过 `array_map_ops`、栈泄漏或其它任意读，得到 kernel base 与镜像可读范围。
2. 搜索符号名串：在 `[base, base + image_size)` 内按 4 字节步进，先比较首 4 字节（`"init"` = `0x74696e69`），命中后读后续字节确认完整 `"init_pid_ns\0"`，得到字符串地址 S。
3. 反查 name_offset：在 `__ksymtab` 段（或整个镜像）按 4 字节步进，读 `W = arb_read32(A)`；若 `A + (int64)(int32)W == S`，记录候选 `entry = A - 4`。
4. 取 value_offset：`sym = entry + (int64)(int32)arb_read32(entry)`；校验 `sym` 落在内核数据段，并可选读取 `init_pid_ns` 的 idr 字段做语义校验，排除 `__kstrtabns_*` 等巧合字符串。
5. 用得到的 `init_pid_ns` 地址继续后续链：走 idr/radix tree 找到自身 pid 的 `struct pid`，经 `pid->tasks[0]` 与 `pid_links[0]` 反推 `task_struct`，读 `cred` 后用任意写提权（见关联卡）。
6. 同一方法可定位其它导出数据符号（如 `init_cred`、`modprobe_path` 若导出），只需替换目标字符串。

## PoC

```c
/* arb_read32：任意 4 字节读原语；kbase/img_size 来自前置泄露 */
static uint64_t find_ksym(const char *name) {
    size_t nlen = strlen(name);
    /* 1) 扫描 __kstrtab 字符串 */
    uint64_t str_addr = 0;
    for (uint64_t a = kbase; a < kbase + img_size; a += 4) {
        if (arb_read32(a) != *(uint32_t *)name) continue;
        char buf[64] = {0};
        for (size_t i = 0; i < nlen; i += 4)
            *(uint32_t *)&buf[i] = arb_read32(a + i);
        if (memcmp(buf, name, nlen) == 0 && buf[nlen] == '\0') { str_addr = a; break; }
    }
    if (!str_addr) return 0;

    /* 2) 反向匹配 name_offset：A + (int32)W == str_addr */
    for (uint64_t a = kbase; a < kbase + img_size; a += 4) {
        int32_t w = (int32_t)arb_read32(a);
        if (a + (int64_t)w != str_addr) continue;
        uint64_t entry = a - 4;                       /* __ksymtab_<name> */
        int32_t voff = (int32_t)arb_read32(entry);
        uint64_t sym = entry + (int64_t)voff;         /* 目标符号地址 */
        if ((sym >> 40) == 0xffffffULL)               /* 数据段规范性校验：canonical 高地址 */
            return sym;
    }
    return 0;
}
/* init_pid_ns = find_ksym("init_pid_ns"); */
```

## 变体与关联

- 关联（同一 PREL32 换算、不同场景）：[[binary-pwn-kernel-fgkaslr-ksymtab-kernel-symbol-value-offset-recovery]] 处理 FGKASLR 下用**已知 vmlinux 固定偏移**的 `__ksymtab_commit_creds` 条目读 `value_offset` 恢复函数地址（ROP 两阶段）；本卡是不依赖任何固定偏移、运行时先搜字符串再反查条目的做法，目标为数据符号，两者共享 `entry + (int32)value_offset` 的换算规则。
- 变体：若已知 `__start___ksymtab`～`__stop___ksymtab` 段范围，可直接遍历条目、用 `name_offset` 取出名字比对，无需反向等式扫描，速度更快。
- 变体：关闭 `CONFIG_HAVE_ARCH_PREL32_RELOCATIONS` 的老内核 `struct kernel_symbol` 是绝对地址布局（`unsigned long value; const char *name; ...`），按 8 字节指针读取并把 `name` 指针与 S 比对即可。
- 变体：`__kstrtabns_*`（namespace 字符串）与符号名同段，若目标符号带 namespace，`namespace_offset` 同样可用"谁指向我"方式定位。
- 关联：[[binary-pwn-kernel-init-pid-ns-idr-radix-tree-task-struct-lookup]]（本卡的下游消费者）、[[binary-pwn-kernel-cve-2021-3490-ebpf-alu32-bitwise-bounds-lpe]]（`bpf_map->btf` 4 字节任意读与 `map_push_elem` 任意写实现）、[[binary-pwn-kernel-ebpf-verifier-inconsistent-register-arbitrary-rw]]（eBPF 越界到任意读写通用链）、[[binary-pwn-kernel-cve-2020-27194-ebpf-alu32-or-bounds-lpe]]（其利用尾部即复用本卡所在链条）。
- 边界：无任意读不可行；非导出符号无条目；扫描区间必须落在已映射的内核镜像内，否则任意读实现可能 oops；镜像被 LTO/大范围裁剪时字符串仍存在但条目可能被裁掉；`kptr_restrict`/`dmesg_restrict` 不影响该法（直接读内存，不经过符号接口）。

## 检测与防御

- 检测：非特权 eBPF 加载后出现高频 `BPF_OBJ_GET_INFO_BY_FD`（4 字节任意读的典型节奏）、`bpf_map->btf` 被改写；内核 oops 落在镜像字符串区/`bpf_map_get_info_by_fd`；进程 cred 随后被清零。
- 防御：修复并禁用非特权 eBPF（`kernel.unprivileged_bpf_disabled=2`，仅授予可信进程 `CAP_BPF`），开启 `bpf_jit_harden`；开启 KASLR 并避免任何 kernel base 泄露（本方法依赖 base 定位扫描区间）；`kptr_restrict` 等符号接口加固无法阻止内存扫描，防护重点是消除任意读原语；`CONFIG_STRICT_KERNEL_RWX` 与只读 `__ksymtab` 保持开启，防止条目被就地篡改。
