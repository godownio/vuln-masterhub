---
id: ctf-pwn-heap-countdown-thread-uaf-content-match-refree-fastbin-dup
title: HTTP memo 服务倒计时线程 UAF：free 后不清空全局数组内容指针 + /add 按内容匹配重置已有条目 count，strcmp 命中 fastbin fd 字节即可二次 free 造 fastbin dup；/list 回显悬空内容泄堆基址
type: scenario
domain: ctf
path: ctf/pwn
technique: countdown-thread-uaf-content-match-refree-fastbin-dup
tags:
- ctf
- pwn
- heap
- uaf
- double-free
- fastbin-dup
- http
- thread
- countdown
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1401
  verified_at: '2026-12-20T01:11:13+08:00'
  notes: 已对照原文核对服务交互、线程倒计时 free 逻辑、内容匹配分支、堆布局与 EXP；未复现。
url: /docs/ctf/pwn/ctf-pwn-heap-countdown-thread-uaf-content-match-refree-fastbin-dup/
draft: false
kb_aliases:
- 倒计时线程 UAF count 重置
- memo count 内容匹配 double free
- HTTP memo 堆题 倒计时线程
- free 不清空指针 再次 free fastbin
- list 回显悬空内容 泄堆基址
- 内容匹配重置 count 二次释放
---

## 一句话结论

一个用 HTTP 请求行解析 stdin 的 memo 服务（`POST /add` 加 `memo=<内容>&count=<数>` 条目、`POST /count` 起倒计时线程、`GET /list` 回显各条目内容与 count）里，线程把 count 递减到 0 后 `free(content)` 却不把全局数组 `ptr[]` 里的内容指针置空；之后 /add 提交的 `memo` 若与某条已释放条目的悬空内容 `strcmp` 相等，程序走「更新已有条目」分支只改写该条目的 count/flag、不再分配——而悬空内容的前 8 字节正是 free 留下的 fastbin fd 指针。于是攻击者把该 fd 指针字节（去掉高位 `\x00`）当 memo 提交，就把已释放条目的 count 重置回 1，约 1~2 秒后线程对同一块再次 free → fastbin dup；同时 `/list` 把悬空内容当字符串回显，直接读出 fastbin fd 泄堆基址（`heap_base = leak - 0x20`）。

## 原理

- **服务交互契约**：每行请求形如 `POST /add Connection: keep-alive`（`sscanf("%s %s %s")` 取 method/path/第三段 token；输入必须包含 `Connection: keep-alive` 子串，否则主循环退出）；请求体放在行内分隔标记之后（`\r\n\r\n` 后 +4、`\n\n` 后 +2 或 `\r\r` 后 +2）。路由含 `GET /list`、`POST /add`、`POST /count`、`POST /echo` 等。
- **/add 解析与 0x50 上限**：请求体经 `sscanf("%10[^=]=%80s")` 加 `strtok("&")` 解析为 `memo=<内容>&count=<n>`，要求键为 memo、count 且 `atoi(n) >= 0`；内容缓冲有 `memset(&s2, 0, 0x50)`，长度上限 0x50。
- **条目结构**：全局 `ptr[16]` 保存堆上 0x10 字节结构体 `{char *content; int count; short flag;}`；新条目先 `malloc(0x10)` 结构体、再 `malloc(strlen(content))` 内容并 `strncpy`，count 写 +8、flag 清 0，挂到第一个空槽 `ptr[i]`。
- **倒计时线程（UAF 根因）**：`POST /count` 里 `pthread_create(start_routine)`。线程循环：对每个 `ptr[i]`，若 `count > 0` 则 `count--`、`flag=1`、`++v2`；否则若 `count == 0 && flag` 则 `flag=0` 后 `free(*(void**)ptr[i])`——**free 的是内容指针，且 `ptr[i]` 不置空**；每轮 `sleep(1)`，`while(v2)` 继续（没有任何 count>0 的条目时线程退出，要再 free 需再次 POST /count）。因此某条目 count 减到 0 之后，还要等下一个循环才真正 free（这就是需要 sleep(1)/sleep(2) 等线程的原因）。
- **内容匹配只改 count、不回写内容**：/add 命中已有条目时只执行 `*(_DWORD*)(entry+8)=atoi(&nptr); *((_WORD*)entry+6)=0;`（重置 count 并清 flag），**不重新分配、不写内容**。由于 `ptr[i]` 悬空，`strcmp(content, s2)` 读的是已释放块里 free 留下的 fastbin fd 指针；只要提交的 memo 字节串等于这 8 字节指针（截到第一个 `\x00` 之前即可），就命中该条目并把 count 重新设为 1、flag 清 0 → 下一轮倒计时再次 `free` 同一块 → double free（fastbin dup）。
- **为什么能匹配到**：fastbin 后进先出。连续 add 若干 count=1 的小条目（如 A/B/C/D 各 8 字节，malloc(8)→0x20 块），/count 后线程按 `ptr` 下标顺序 free：A→B→C→D，链为 D→C→B→A。第 3 个条目 C 的悬空内容前 8 字节是它的 fd = B 的内容块地址（用 `/list` 泄漏的堆基址可算，例：`heap_base+0x60`）；用 `.replace('\x00','')` 去掉地址高位的 0 字节后提交，`strcmp` 会在第一个 `\x00` 处自然结束并判等。
- **/list 泄漏**：`GET /list` 把每个 `ptr[i]` 的 content 当字符串打印（HTML 表 `<td>内容</td><td>count</td>`）。已释放条目的内容已被 fastbin fd 指针覆写 → 直接读出 fd（`u64(data.ljust(8,'\x00'))`），`heap_base = leak - 0x20`。
- **时序**：add 后先 `sleep(1)` 让线程看到 count>0；`POST /count` 后再 `sleep(2)` 等线程完成「减 1」与「下一轮 free」两个循环；否则后续步骤会跑在 free 之前。

## 触发条件

- 目标服务可交互，能发 `POST /add`、`POST /count`、`GET /list`（请求行需带 `Connection: keep-alive`）；
- 服务端采用「后台/倒计时线程按 count 到期 free 内容」且 free 后不清空容器里的指针（悬空）；
- 同一内容再次 add 时走「更新已有条目」分支且只改 count/flag，不校验该条目是否已释放；
- 内容可写任意非 `\x00` 字节（`sscanf %s`/`strlen` 遇 `\x00` 截断），且 /list 可回显内容；
- 旧 glibc（无 tcache/无 safe-linking 的 fastbin）下 fd 为裸指针，泄漏与字节匹配才直接成立。

## 利用步骤

1. 先 add 若干 count=1 的小条目（`A'*8`、`B'*8`、`C'*8`、`D'*8`，各 malloc(8)→0x20 块）和若干 0x30 内容条目（0x40 块），再 add 一条 count 很大（如 123456）的条目；`sleep(1)` 后 `POST /count`，`sleep(2)` 等线程逐个 free 掉 count=1 的内容（留下悬空指针）。
2. `GET /list` 读出悬空条目内容（fastbin fd 指针）→ `heap_base = leak - 0x20`。
3. 计算第 3 个条目 C 的悬空内容（其 fd = B 的内容块地址，例：`heap_base+0x60`），以其字节（`.replace('\x00','')` 去掉 NUL）作为 memo 内容 `add(..., 1)`：命中 C 的悬空条目 → C.count 重置为 1、flag=0，不分配新块。
4. `POST /count`、`sleep(2)`：线程把 C.count 1→0，下一轮再次 `free(C.content)` → fastbin 0x20 出现 C 与 D 的循环链（C→D→C，A→B→A 式 fastbin dup）。
5. 之后用 dup 链做任意分配（见关联卡：伪造 0x21 假块 → 打到 atoi@GOT）。

## PoC

```python
from pwn import *
p = process('./pwn')
def add(content, idx):
    p.sendline(b'POST /add Connection: keep-alive\n\nmemo=' + content + b'&count=' + str(idx).encode())
def count():
    p.sendline(b'POST /count Connection: keep-alive')
def ls():
    p.sendline(b'GET /list Connection: keep-alive')

for ch in b'ABCD': add(bytes([ch])*8, 1)        # 0x20 内容块，count=1
for ch in b'EFGH': add(bytes([ch])*0x30, 1)     # 0x40 内容块，count=1
add(b'F'*24, 123456)
sleep(1); count(); sleep(2)
ls()
p.recvuntil(b'<td>'); data = p.recvuntil(b'<')[:-1]
leak = u64(data.ljust(8, b'\x00'))
heap_base = leak - 0x20
sleep(1)
add(p64(heap_base + 0x60).replace(b'\x00', b''), 1)   # 命中第 3 条悬空内容(fd)
count(); sleep(2)                                      # 再次 free → fastbin dup
```

## 变体与关联

- **后续阶段**：[[ctf-pwn-heap-fastbin-dup-content-fake-chunk-overlap-got-atoi-leak]]（用 dup 伪造 0x21 假块重叠分配到 GOT 泄 atoi）、[[ctf-pwn-heap-content-size-cap-got-misaligned-0x40-fake-chunk-quote-nul-bypass-sscanf-got-onegadget]]（第二轮 dup 错位 0x40 假块覆写 sscanf@GOT 打 one_gadget）。
- **同族堆题逻辑缺陷**：[[ctf-pwn-http-api-delete-size-uaf-freehook-setcontext-orw]]（HTTP API 堆题 delete 清 size 不清指针 → UAF 复活）、[[ctf-pwn-heap-srand-rand-predict-action-double-free-fastbin-note-array-onegadget]]（菜单题残留链表节点造 double free → fastbin dup）、[[ctf-pwn-singly-linked-list-fastbin-dup-bss-head-arbitrary-rw-freehook-system]]（单向链表重复 add 触发 fastbin dup）、[[binary-pwn-heap-fastbin-dup-bss-chunk-arbitrary-alloc]]（fastbin dup A→B→A 循环 + fd 指向假块）。
- **变体**：任何「延时/计数到期线程 free 但不置空引用」的容器 + 「按内容相等更新已有条目」的接口，都能把一次内容匹配变成对已释放块的再次 free；若接口还回显内容，泄漏与 dup 一步到位。
- **边界**：memo 内容不能带 `\x00`（sscanf %s/strlen 截断或崩溃），地址只取到第一个 0 字节之前；free 发生在 count 减到 0 的下一轮循环，线程在没有 count>0 条目后会退出，需要再次触发 /count。

## 检测与防御

- **修复**：free 内容后立即把 `ptr[i]` 置 NULL（或删除条目）；「更新已有条目」分支不得对已释放条目生效，更新时应重新校验并写入内容而不是只改 count；把 count/flag 复用改成带代次（generation）的句柄。
- **同步**：工作线程与请求处理共享状态时加锁，free 与置空放在同一临界区，避免依赖 sleep 硬等。
- **检测（CTF 外）**：容器/对象生命周期内出现对同一地址二次 free、fastbin 链成环（A→B→A）、悬空指针仍被 strcmp/回显读取，均属异常信号；启用 tcache/safe-linking 与 glibc 默认 double free 检查可抬高利用门槛。
