---
id: binary-pwn-heap-race-edit-stale-size-strncpy-overflow
title: 多线程堆 edit 的快照 TOCTOU：取 size 后 sleep 再按旧尺寸 strncpy，free+重分配同一索引造成旧尺寸溢出
type: scenario
domain: binary
path: binary/pwn/heap
technique: multithread-heap-edit-stale-size-race-overflow
tags:
- pwn
- heap
- race-condition
- toctou
- multithread
- glibc
- overflow
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1107
  verified_at: '2026-12-13T03:00:09+08:00'
  notes: 已对照原文与图01-16核对：checksec Full RELRO/Canary/NX/PIE/CET，chunk_list[16]→元数据块{data_ptr,size}→数据块结构；add 源码判 79<size<=104（有效0x50-0x68，已据此修正卡内0x4f）；edit 先取 chunk_list[v2]->size 再 sleep(1) 后重新取指针 strncpy，race 窗口内 free(0)+new(0x58)×2，旧 0x62 写入新 0x58 块溢出 0xa 字节（prev_size/头size低位/data_ptr低2字节，已修正原描述‘覆盖size’为精确字段），strncpy n=0x62 图16 现场一致；exp 未本机复跑
url: /docs/binary/pwn/heap/binary-pwn-heap-race-edit-stale-size-strncpy-overflow/
draft: false
kb_aliases:
- 条件竞争堆编辑
- edit size 快照 TOCTOU
- sleep 窗口旧尺寸溢出
- free 后重分配同索引溢出
- 多线程堆条件竞争
- size 读取与使用分离
---

## 一句话结论

多线程堆菜单程序中，若 `edit` 先从元数据读出 `size` 存入局部变量，随后在拷贝前 `sleep`/阻塞，拷贝时又重新读取全局槽位里的数据指针，就会产生 TOCTOU：在阻塞窗口内用另一线程 `free` 掉该索引并按更小尺寸重新 `add` 两个块（槽位被重新占用、NULL 检查通过），醒来后程序以**旧 size** `strncpy` 到**新数据块**，多出的字节溢出到相邻元数据块，覆盖其数据指针/尺寸——由此获得部分指针覆盖与后续任意写。

## 原理

- **程序结构**：主线程维护 `chunk_list[16]`，每项指向一个 0x10 元数据块 `{data_ptr, size}`；`add` 申请元数据块 + 0x50–0x68 大小的数据块（源码判 `79 < size ≤ 104`，0x4f 会被拒），`strncpy` 拷入内容并记录 size；`free` 释放两个块并把槽位置 0（无直接 UAF）；`show` 打印 `data_ptr` 指向的内容。
- **快照与使用分离**：`edit(idx, content)` 的伪代码为
  `size = chunk_list[idx]->size; sleep(1); if (chunk_list[idx]) strncpy(chunk_list[idx]->data_ptr, dest, size);`
  注意 `size` 在 sleep 前读入局部变量，而 `chunk_list[idx]->data_ptr` 在 sleep 后才重新读取。
- **竞争窗口**：每条命令由独立线程处理，`edit` 的 `sleep(1)` 让出执行权；此时另一线程执行 `free(idx)`（释放旧数据块与元数据块、槽位置 0），再 `add` 两次：第一次把槽位 idx 重新填上新的元数据块（数据大小 0x58），第二次占用槽位 idx+1。`edit` 醒来重新读取槽位时已非 NULL，检查通过。
- **旧尺寸写新块**：新数据块只有 0x58 字节，但局部变量 `size` 仍是旧块的 0x62；`strncpy` 按 0x62 写入，越过新数据块末尾 0xa 字节，落在相邻的 0x10 元数据块上：前 8 字节盖掉其 chunk 头的 prev_size、第 9–10 字节盖掉 chunk 头 size 的低位（被 0x61 填充，泄露前该块不参与再分配故可容忍），最后 2 字节正好落在该元数据的 `data_ptr` 低 2 字节（可控）。
- **为什么能精确覆盖**：元数据块与数据块由 `malloc` 按序分配，数据块 0x58 后紧跟下一元数据块（0x10），溢出偏移固定；输入的 payload 为 `'a'*0x60 + 末2字节`，`strncpy` 的 n 恰为 0x62，不会因补零破坏更后面的数据。
- **后续利用**：被改写的 `data_ptr` 成为部分可控的读/写指针——`show` 用它泄露（见 `binary-pwn-heap-thread-arena-partial-pointer-leak-main-arena-argv`），`edit` 用它把数据写到 libc 内函数指针表/栈上（strncpy 补零约束见该卡）。多线程目标还可通过多次重复竞争，逐个改写不同元数据块。

## 触发条件

- 多线程/多任务处理：命令由不同线程并发执行，或存在异步回调，使阻塞窗口内其他操作能生效。
- `edit` 等操作在“读取尺寸/类型”与“使用对象”之间存在 `sleep`、IO、锁等待等阻塞点，且阻塞后重新从全局表取对象。
- `free` 清空槽位后，`add` 能重新占用同一索引（本程序线性扫描第一个空槽），使阻塞后的 NULL 检查通过。
- 可控制重新分配后的尺寸（比旧尺寸小），形成溢出；数据块与元数据块相邻布局固定。
- 目标 glibc 版本不限，但需多线程 arena（非主 arena）与可控的后续泄露/写原语配合。

## 利用步骤

1. 创建一个较大数据块（如 size 0x62），记录 idx=0。
2. 发送 `edit(0, payload)`，payload 长度按旧 size 构造（`'a'*0x60 + 2 字节目标指针低位`），随后立即发送 `free(0)` 与两次 `add(0x58 内容)`，让它们在 `sleep(1)` 窗口内按序执行。
3. `sleep` 结束后，旧 size 的 `strncpy` 溢出覆盖槽位 1（新分配的第二个块的）元数据 `data_ptr` 低 2 字节。
4. 用 `show(1)` 或后续 `edit(1, ...)` 使用被改写指针：泄露 libc/栈，或向目标地址写入（结合部分覆盖泄露卡）。
5. 重复竞争可改写更多元数据块（每轮新建旧尺寸块、edit、free、add×2），构造任意写/ROP。
6. 若需向 libc 地址写 system 等指针，注意 `strncpy` 不足长度会补 `\x00`：把目标指针改为“目标−offset”，payload 先用填充占满 offset，再写目标值，避免补零破坏目标前的数据。

## PoC

```python
def new(content):  # 输入内容长度即数据块大小 0x50-0x68
    sl(b'1 ' + content)

new(b'a'*0x62)                       # idx 0，size=0x62
edit(0, b'a'*0x60 + b'\xa0\x08')     # 旧尺寸快照后进入 sleep
free(0)                              # sleep 窗口内释放槽位 0
new(b'a'*0x58)                       # 槽位 0 重新占用（新 size=0x58）
new(b'a'*0x58)                       # 槽位 1
sleep(2)                             # 等 edit 醒来按 0x62 拷贝 -> 溢出覆盖槽位1元数据
show(1)                              # 用被改写的 data_ptr 泄露
```

（实际竞态为：`edit` 线程在 `sleep(1)` 时主线程处理后续命令；脚本里连续发送即可，`sleep(2)` 只是等待溢出完成。）

## 变体与关联

- **阻塞点替换**：`sleep` 可换成文件/网络 IO、锁等待、`wait` 等任何让出执行权的点；判定方法是源码中“读取校验值 → 阻塞 → 使用同一对象”的结构。
- **类型/权限快照**：同一模式也可快照“类型/权限/长度”等元数据，阻塞期间对象被替换成不同类型，醒来后按旧类型解释，可造成类型混淆。
- **变体：槽位复用**：若 `free` 不清槽位，则是 UAF；本卡强调清槽位后通过“重新占用同一索引”绕过 NULL 检查。
- **泄露与写入**：后续部分指针覆盖见 `binary-pwn-heap-thread-arena-partial-pointer-leak-main-arena-argv`；任意写打 libc 函数指针/栈 ROP 与既有 heap 利用卡同族。
- **真实软件**：多线程服务端的“校验后使用”竞态（TOCTOU）普遍存在，本卡思路可迁移到文件描述符、缓存对象等场景。

## 检测与防御

- 修复：在阻塞前对对象加引用计数/锁，阻塞后重新校验尺寸与对象身份；或把 `size` 与指针一起在同一临界区内取出并在使用前重新比对。
- 不要在持有校验结果的情况下跨阻塞点使用全局可变对象；`edit` 应重新读取 size 并与当前对象核对。
- 编译加固：ASan/TSan 检测数据竞争与越界；多线程堆题常开 PIE/Canary/Full RELRO，需配合泄露原语。
- 审计特征：`sleep(`/`usleep(`/`wait` 附近的 `memcpy`/`strncpy`；从全局数组取出的指针在阻塞后再次解引用。
- 运行时：对写操作做长度与对象版本检查；限制单条命令的尺寸范围并记录元数据版本号。
