---
id: ctf-pwn-vmpwn-boom2-no-output-map-stackptr-onegadget-retaddr
title: 无输出汇编类 VM 从 mmap 数据区取出栈指针，用加立即数指令把 __libc_start_main 改造成 one_gadget 写回返回地址
type: scenario
domain: ctf
path: ctf/pwn
technique: vmpwn-no-output-map-stackptr-onegadget
tags:
- ctf
- pwn
- vmpwn
- vm
- no-output
- one-gadget
- retaddr
- mmap
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-23'
updated: '2026-12-09'
verification:
  verified_by: verifier-V1012
  verified_at: '2026-12-09T22:06:51+08:00'
  notes: 已对照原文核对：两次 malloc(0x40000) mmap、数据区预存栈地址 a2+1、0x0/0x6 可控下标（可负）、0x9/0x11/0x13 指针搬运、25 号加立即数、flat 指令序列与立即数 -0xe8/off 均与原文 exp 一致；已修正触发条件中无输出种 leak 的笔误；原文无版本未设 affected_versions；未执行 PoC
url: /docs/ctf/pwn/ctf-pwn-vmpwn-boom2-no-output-map-stackptr-onegadget-retaddr/
draft: false
kb_aliases:
- 汇编类 VM
- 无输出 VM one_gadget
- VM 加减指令写返回地址
- mmap 数据区栈指针
---

## 一句话结论

在只能执行一次、最多 30 条指令且完全没有输出函数的 64 位 VM 题里，如果数据区（mmap 得到）里预先存了宿主栈地址、VM 又提供可控下标越界读与“取地址→取值→加减立即数→再写回”的指令组合，就可以不泄露任何地址：把栈地址减固定偏移得到返回地址槽位，再把从固定 libc 处读到的 `__libc_start_main+240` 加常量化成 one_gadget，经双重解引用写回返回地址，VM 退出时拿 shell。

## 原理

- **mmap 数据区与栈地址**：`main` 两次 `malloc(0x40000)`（超过 mmap 阈值）得到两块 mmap 区，并在数据区里依次压入 `0x1E、0xD、a1-1、a2+1`（`a2+1` 是宿主栈地址），再把数据区自身地址存回堆中——数据区与栈、libc 的相对偏移在题目环境（ASLR 关闭/固定 libc）下是常量。
- **越界读原语（0x0/0x6）**：0x0 执行 `v36 = &chunk_8000_addr[*buf]`，`buf` 来自输入（有符号，可负），可读到数据区之前保存的栈地址；0x6 执行 `chunk_8000_addr_sub_1 = &chunk_8000_addr_sub_2[-*buf]`（地址差的单位要乘 8），把“写目标”挪到任意相对位置。
- **取值与双重解引用（0x9/0x11/0x13）**：0x9 为 `v36 = *(qword*)v36`；0x11 为 `**v13 = v36`（两次取值后写）；0x13 为 `*chunk_8000_addr_sub_1 = v36`，三者组合可在“数据区槽位”“栈地址槽位”“返回地址”之间搬运指针。
- **加减立即数（原文 exp 的 25 号指令）**：`v36 += 指令流中的 8 字节立即数`，用来把栈地址修正为返回地址（`stack_addr - 0xe8`），把 `__libc_start_main+240` 修正为 one_gadget（`+ (one_gadget - (__libc_start_main+240))`）。
- **无输出拿 shell 的完整链**：`0,-4` 越界读拿到数据区里的栈地址 → `9` 取值 → `25` 加 `-0xe8` 得到 `retn_addr` → `6,0x101e0`/`6,-0x101e3` 调整写指针 → `13` 把 `retn_addr` 存回数据区槽位 → `9` 再把该槽位值取回 v36 → `25` 加 one_gadget 差值 → `6,-0x101e1` + `11` 把 one_gadget 写回真正的返回地址 → VM 函数返回时执行 one_gadget。
- **为什么成立**：题目把“栈地址”写进了攻击者读得到的 mmap 数据区，且 VM 的越界读写/算术指令 unchecked；在没有 PIE/ASLR 随机化或 libc 基址固定的比赛环境里，所有中间地址都能用常量偏移算出来，不需要任何泄露。

## 触发条件

- 64 位 Linux 的汇编类 VM 题：数据区为 mmap 固定布局，且预先保存了宿主栈地址（或任何与栈相对偏移固定的指针）。
- VM 可执行一次（最多约 30 条指令），没有输出函数可用于泄露；ASLR 关闭或 libc 基址/ mmap 地址固定（原文 exp 直接写死 `libc_base=0x7ffff7a0d000`）。
- 指令集中存在：可控下标取地址、解引用取值、加减立即数、以及可指定写目标的存值指令。
- 目标 libc 有可用 one_gadget，且与 `__libc_start_main` 的偏移已知。

## 利用步骤

1. 逆向 VM 指令与数据区布局，确认数据区里存有栈地址、指令 0x0/0x6 的下标可负、以及加减指令从指令流取立即数。
2. 用 `0,-4; 9` 从数据区读出栈地址；用 `25,-0xe8` 得到 main 返回地址（具体偏移按调试确定）。
3. 用 `6,±差值; 13` 把 `retn_addr` 与数据区某槽位关联，再用 `9` 从该槽位取回。
4. 用 `25,one_gadget-(__libc_start_main+240)` 把从 libc 读到的返回地址改造成 one_gadget（原文直接拷贝 `__libc_start_main+240` 再加法）。
5. 用 `6,-差值; 11` 把 one_gadget 写回 `retn_addr`；程序从 VM 返回时触发。
6. 与题目给定 libc 核对 one_gadget 偏移；若环境开启 ASLR 需先用同类原语泄露。

## PoC

原文 exp 的核心指令序列（`flat` 中的每条指令由作者按题目指令编码展开）：

```python
payload = flat([
    0,-4,        # v36 = 数据区[-4]（其中存有栈地址）
    9,           # v36 = *v36 -> 栈地址
    6,0x101e0,   # 调整写指针到数据区槽位
    25,          # v36 += 立即数(-0xe8) -> retn_addr
    6,-0x101e3,  # 调整写指针
    13,          # *chunk_8000_addr_sub_1 = v36（保存 retn_addr）
    9,           # v36 = *v36 -> retn_addr 处原值
    6,0x101e0,   # 调整写指针
    25,          # v36 += off(one_gadget-(__libc_start_main+240))
    6,-0x101e1,  # 调整写指针
    11,          # **v13 = v36（把 one_gadget 写回返回地址）
])
payload = payload.ljust(8*26,'\x00')
payload += flat([-0xe8, off, 0x12345678])  # 被 25 号指令消费的立即数
```

完整脚本见原文。

## 变体与关联

- 变体：若目标开启 ASLR、libc 基址未知，可先用 VM 越界读把栈上残留的 libc 指针读出来算 libc_base，再按同样步骤写返回地址。
- 变体：无 one_gadget 时可把返回地址改造成 ROP 链（需要在数据区预置 gadget 地址或用算术合成），思路与“无输出 VM 算术自举”一致。
- 关联：[[ctf-pwn-vm-arith-bootstrap-rop-residual-libc-pointer]]（同为无输出 VM 用算术自举栈/ libc 地址后写返回地址，但那条链的指针来自栈上残留 libc 指针，且最终布置的是 ROP 链；本题的栈地址来自 mmap 数据区的显式保存，写回的是 one_gadget）；[[ctf-pwn-vmpwn-easyvm-oob-write-malloc-hook-onegadget]]（同期的有输出 VM 题，走泄露 + hook 路线）。

## 检测与防御

- 出题/防御视角：不要把宿主栈地址、堆地址写入 VM 可读的数据区；VM 的数组下标与写指针必须做无符号范围检查，禁止负下标换算后落到数据区之外。
- 关闭“指令流中直接携带可控立即数参与指针运算”的宽松语义，或在每次内存访问前校验地址落在 VM 自己的内存范围内。
- 开启完整 ASLR/PIE 并随机化数据区位置，可让依赖固定偏移的算术自举链失效。
