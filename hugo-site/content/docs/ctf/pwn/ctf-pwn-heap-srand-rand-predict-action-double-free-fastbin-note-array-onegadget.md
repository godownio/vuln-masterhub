---
id: ctf-pwn-heap-srand-rand-predict-action-double-free-fastbin-note-array-onegadget
title: 随机菜单 note 堆题（glibc 2.23）：srand(time) 预测 rand()%4 规划跨天动作，借 add_note『tomorrow』残留链表节点制造 double free → fastbin dup 劫持 note 指针数组任意读写 → one_gadget
type: scenario
domain: ctf
path: ctf/pwn
technique: srand-rand-predict-menu-action-crossday-double-free-fastbin-note-array-onegadget
tags:
- ctf
- pwn
- heap
- glibc-2.23
- double-free
- fastbin-dup
- srand-predict
- one-gadget
- note
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-16'
verification:
  verified_by: V1315
  verified_at: '2026-12-16T00:11:38+08:00'
  notes: '已对照原文 Random 题 PoC 与文字核对：libc.srand(None) 预计算 rand()%4 动作序列（0x30 项），add_note 的 tomorrow 选项使节点残留 game list 但被 free 进 fastbin，次日重分配成别名→double free→fastbin dup 劫持 note 数组（预置 0x21）→update/view 任意读写，view 泄 free 并覆盖 free@got 为 one_gadget 0xf1147（原文 PoC 注释 #free_got；已把卡内 __malloc_hook 改为 free@got，并修正检测条目中误粘贴的 0x80000000 文案）；dedup 仅自匹配（3 个 related 为普通 fastbin/malloc_hook 题非同链）；四个 wikilink 存在；无比赛名，无 sources 字段，domain=ctf 与 path 第一段一致。'
url: /docs/ctf/pwn/ctf-pwn-heap-srand-rand-predict-action-double-free-fastbin-note-array-onegadget/
draft: false
kb_aliases:
- Random 堆题
- rand 预测菜单动作 double free
- tomorrow 残留节点 double free
- fastbin dup note 数组 任意读写
- one_gadget 0xf1147
---

## 一句话结论

note 菜单题每天可操作 0~10 次且每步动作由 `rand()%4` 随机（add/update/delete/view）；用目标同版本 libc 的 `srand(time)` 本地预计算整段随机序列并规划动作：借 `add_note` 的「another note, tomorrow?」选项让节点仍留在 game list 却被释放进 fastbin，次日该块再分配给新 note 形成同一块的两个节点 → double free；再用 fastbin dup 把 fd 指向 note 指针数组（预置 0x21 块过 size 检查），改指针数组后 update/view 任意读写，泄 free@got 得 libc、写 one_gadget（0xf1147）到 hook 拿 shell。

## 原理

- **动作可预测**：程序每日问「How many times … today? (0~10)」并随机选动作（0 add / 1 update / 2 delete / 3 view，由 rand()%4 决定）；种子来自时间（原文 `libc.srand(None)` 等价 srand(time(NULL))）。用 ctypes 加载与目标同版 libc 调用 `srand(int(time.time()))`，再循环 `rand()%4` 即得整段动作序列，可规划出「今天做什么、做几次」以凑出利用需要的顺序。
- **跨天悬空节点**：add_note 完成时问「Do you want to add another note, tomorrow?」——选择 Y 时该 note 节点仍挂在 game list，但会被 free 进 fastbin；次日同一 fastbin 块被再分配给新 note，于是 game list 中两个节点指向同一堆块（别名）。待 fastbin 为空时再 delete 其中一次即构成 double free（否则遍历 game list 会异常）。
- **fastbin dup**：double free 块（A）进入 fastbin 后经 add_note 连续分配：第一次弹 A，即可在 A 中写 fd=B（如指向 note 指针数组的位置——需该处事先存在一个 size 0x21 的 note 以满足 fastbin size 校验）；再次 malloc 返回 A、B、A……从而在目标位置「分配」出 note 对象。
- **任意读写→one_gadget**：把 note 指针数组某条目的指针改成目标地址后：view 读 8 字节（读 free@got（elf_base+0x203018，原文 PoC 注释 #free_got）得 libc 基址），update 写 8 字节（把 one_gadget 0xf1147 写到 free@got）。glibc 2.23 无 safe-linking；写入后由 free 调用触发 one_gadget（约束 `[rsp+0x70] == NULL`）。
- **原文 PoC**：`ctypes.CDLL("./libc-2.23.so"); srand(None)` 预计算 `actions`（0x30 项，记录每动作下标）；再按天发送次数与 Y/N 完成 add_note(0x21)/delete/update/view，最后 `update(2, p64(libc_base+0xf1147))` 并交互拿 shell。

## 触发条件

- 程序用时间种子 `srand(time)`/`rand()` 决定菜单/操作序列，且本地可复现同版 libc rand 序列、时间可对齐；
- 菜单存在 add/delete/view/update 的堆对象，且 add 有「明天/跨天」类似选项造成节点残留与释放；
- glibc 2.23（fastbin 无 safe-linking、无 tcache）；
- 存在可被 fastbin dup 指向的指针数组或目标地址（BSS 上的 note 数组等）。

## 利用步骤

1. 用 ctypes 加载目标同版 libc，`srand(int(time.time()))` 预计算 `rand()%4` 序列，挑出满足利用顺序的连续动作（原文对 0x30 个动作记录 add/update/delete/view 序列）。
2. 第 1 天：按预测动作 add_note(0x21,"A1Lin") 并选择 tomorrow=Y 留下残留节点；把当天剩余动作用 N 跳过。
3. 第 2 天：让新 note 分配到同一 fastbin 块，形成同一块的两个节点；在 fastbin 为空时 delete 一次制造 double free。
4. 第 3 天：用 add_note 把 double free 的 fastbin fd 劫持到 note 指针数组（该位置要有一个 0x21 的 note 通过 size 检查）。
5. 第 4–6 天：连续分配到达 note 数组，update 改指针为 free@got、view 读 libc；再 update 把 one_gadget 0xf1147 写到 free@got。
6. 触发 free 执行 one_gadget 拿 shell，`cat flag`。

## PoC

```python
import ctypes
libc = ctypes.CDLL("./libc-2.23.so")
libc.srand(None)                      # srand(time(NULL))
actions = [libc.rand() % 4 for _ in range(0x30)]   # 0 add,1 update,2 delete,3 view
# 按 actions 规划每日次数与 Y/N：跨天残留节点 -> double free -> fastbin dup -> note 数组劫持
# view 泄漏 free@got 得 libc；update 写 one_gadget 0xf1147 到 free@got（elf_base+0x203018）
update(2, p64(libc_base + 0xf1147))   # 0xf1147: execve("/bin/sh", rsp+0x70, environ)
```

## 变体与关联

- 关联：[[ctf-pwn-srand-time-rand-sequence-prediction]]（srand(time) 预测 rand 序列的通用卡）、[[binary-pwn-heap-double-free-malloc-printerr-trigger-malloc-hook]]、[[binary-pwn-heap-glibc223-uaf-fastbin-dup-malloc-hook-realloc-onegadget]]、[[binary-pwn-heap-hacknote-content-overlaps-struct-funcptr]]。
- 变体：动作随机可用其他 PRNG 预测方式（同秒复算、状态恢复）；fastbin dup 目标可换 __free_hook/IO 结构；glibc 2.23 之后需 safe-linking 绕过并换 FSOP。
- 边界：随机不可预测或无法本地复现（系统时间偏移大、使用加密随机）、glibc 2.29+、无残留节点选项时不成立。

## 检测与防御

- 检测（CTF 外）：服务端以时间种子 PRNG 决定菜单/业务动作时，同一时间窗口可被本地复算序列；同名堆对象在游戏列表中出现别名/重复指针、fastbin 链被指向 BSS 指针数组属异常。
- 防御：随机数使用加密安全 PRNG；堆加固（glibc 升级带 safe-linking、移除 hook）；对象生命周期用引用计数/句柄，杜绝别名与 double free。
