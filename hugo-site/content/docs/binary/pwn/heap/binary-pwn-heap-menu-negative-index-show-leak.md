---
id: binary-pwn-heap-menu-negative-index-show-leak
title: 菜单堆 show 负索引越界读：借 .bss 自指针泄 PIE，借 unsorted 大块分割残留泄 libc 与 heap
type: scenario
domain: binary
path: binary/pwn/heap
technique: menu-heap-negative-index-show-leak
tags:
- pwn
- heap
- oob
- negative-index
- info-leak
- pie-leak
- libc-leak
- glibc
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1134
  verified_at: '2026-12-13T08:29:19+08:00'
  notes: 已对照原文(无图片)核对：show按%d取负索引无范围校验、ptr[-11]=ptr-0x58=elf+0x4008处自指针值经puts泄6字节、减0x4008得PIE；free(0x500)进unsorted后add(0x108)经largebin分割残留fd泄libc(偏移0x1ed010)、bk泄heap，均与原文exp一致；无source字段、无比赛名、未设affected_versions(目标环境版本非受影响版本)
url: /docs/binary/pwn/heap/binary-pwn-heap-menu-negative-index-show-leak/
draft: false
kb_aliases:
- show 负索引泄 PIE
- 菜单堆越界读
- ptr[-11] 泄 pie
- 自指针泄 PIE
- unsorted 分割残留泄 libc
- 无 UAF 泄露
---

## 一句话结论

菜单堆只在 add 时校验下标、show/delete 却接受任意 `int`（含负数）时，`show(-11)` 会把 `.bss` 中 `ptr` 数组之前的某个全局 qword 当作 `char *` 交给 `puts`；当该位置恰好是一个“指向自身（附近）”的指针时，打印结果就是它自己的 6 字节地址，减去已知偏移即得 PIE 基址。随后把大块 free 进 unsorted、再申请小块触发 largebin 分割，被分配块首部残留 unsorted 的 `fd/bk`（main_arena 与堆指针），`show` 该块即可同时泄露 libc 与 heap 地址。

## 原理

- **下标校验缺失导致越界读**：`show_chunk` 用 `scanf("%d", &v1)` 读下标，直接 `puts(ptr[v1])`，没有 `0 <= v1 < count` 检查；负数下标把 `ptr` 基址向前偏移，读到的仍是 `.bss` 中相邻全局变量/初始化数据，作为字符串指针传给 `puts`。
- **自指针泄 PIE**：`.bss` 中某些初始化数据（本例为 `ptr-0x58` 处）保存着一个指向自身相邻地址的指针（如 `elf+0x4008`）；它的字节串小端以 `\x00` 结尾，`puts` 打印出的 6 字节正是该指针值，减固定偏移（实例 `0x4008`）得到 PIE 基址，且不依赖任何堆操作。
- **unsorted 分割残留泄 libc/heap**：`free` 一个 0x500 大块进 unsorted（前后布置小 chunk 防止与 top 合并）；再 `malloc(0x108)` 时大小不匹配，分配器先把该块从 unsorted 按大小 sort 进 largebin，再从 largebin 取出并分割；返回给用户的前半块内容未清零，其首部仍保留 unsorted 阶段的 `fd/bk`（main_arena 内的 libc 指针）以及堆内指针，`show` 该块即可读回 libc 与 heap 地址。
- **为什么成立**：`ptr` 是 `char **`，`ptr[v1]` 先做指针运算再解引用，负数下标没有边界保护就是任意低地址读；glibc 的 bin 指针在块被重新分配后不会主动抹除，未清零的堆块天然是泄漏洞口。

## 触发条件

- 菜单式堆程序存在 `char *ptr[]` 全局指针数组，`show`/`delete` 下标为有符号 `int` 且未做范围校验（`add` 有校验但 `show`/`delete` 没有）。
- `.bss` 在 `ptr` 前方存在可控/固定的指针数据（自指针、GOT 邻近数据等），能被负下标命中。
- 可 free 不小于 0x400 的块且能申请小块触发分割，目标 glibc 允许 largebin 分割路径（2.31 等）。
- `show` 输出以字符串形式打印（`puts`/`printf("%s")`），遇到 `\x00` 截断。

## 利用步骤

1. `show(-11)`（偏移按目标 `.bss` 布局调试确定），接收一行并去掉换行，六字节小端解包得到自指针，减去其固定偏移（实例 `0x4008`）得到 PIE 基址。
2. 布局：`add(0x108)`（可在此块内预埋后续 fake header）、`add(0x500)`、`add(0x108)`、`add(0x108)`，`free(0x500 那块)` 进 unsorted。
3. `add(0x108)` 触发大块分割，返回块的起始保留 unsorted `fd/bk`；`show` 该块读 8+6 字节，跳过前 8 字节取 6 字节指针，减已知 main_arena 偏移（实例 `0x1ed010`）得到 libc 基址；需要堆基址时同法取 `bk` 对应的堆指针。
4. 用 PIE 基址定位 `ptr` 数组与全局变量，为后续任意写/伪造 chunk 的关卡（如一次固定值任意写）提供地址。

## PoC

```python
# leak PIE：负下标读 .bss 自指针
show(-11)
leak = unpack(rl()[:-1], "all")
elf.address = leak - 0x4008

# leak libc：unsorted 大块分割后残留 fd
payload0 = flat({0x58: pack(0x311)}, filler=b"\x00")
add(0x108, payload0)
add(0x500, b"1")
add(0x108, b"2")
add(0x108, b"3")
free(1)
add(0x108, b"4" * 7)
add(0x108, b"5")
add(0x108, b"6")
show(4)
leak = unpack(r(8 + 6)[8:], "all")
libc.address = leak - 0x1ed010
```

## 变体与关联

- 同样的负下标若落在 `delete` 上就是 OOB free，可释放 `.bss` 中伪造的 chunk 指针（需先布置合法 fake header）。
- 若 `add`/`edit` 同样缺少校验，可把负下标变成向 `.bss` 前方的任意写。
- 无 UAF 时 tcache/fastbin 取出不清 next/fd 也能泄堆地址，与本卡的 unsorted 残留泄露互补。

## 检测与防御

- 所有菜单操作统一校验 `0 <= idx < max_count`，拒绝负数与越界下标（有符号比较后再转无符号）。
- 指针数组与索引计数放在只读页或加校验和，避免 `.bss` 内的相邻数据被当作对象指针。
- 编译期开启 `-ftrapv`/UBSan、运行时堆检查与 ASLR 只能抬高成本，不能替代下标校验。

## 参考手法

- 无
