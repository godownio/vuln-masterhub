---
id: ctf-pwn-snprintf-format-nul-bypass-tcache-overlap-freehook
title: typo：用户输入作 snprintf format 时用 %N$c 输出零字节绕过 \x00 截断，配合 tcache/unsorted 叠块 stdout 泄露与 __free_hook 投毒 getshell
type: scenario
domain: ctf
path: ctf/pwn
technique: snprintf-user-format-positional-zero-byte-nul-truncation-bypass-heap-tcache-freehook
tags:
- pwn
- heap
- snprintf
- format-string
- nul-truncation
- tcache
- unsorted-bin
- free-hook
- glibc-2.31
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1035
  verified_at: '2026-12-10T08:56:50+08:00'
  notes: 已对照原文全文与7张截图核对：snprintf(ptr,(size_t)"%lu",s,8) 用户串作format、%39$c输出NUL绕过\x00截断、tcache/unsorted同块、stderr+216(stdout-8)部分覆写、偏移-0x1ec980、free_hook-8含/bin/sh+free触发system 均与exp/截图一致；7图全读。保留点：低两字节部分覆写是低12bit按页固定、爆破页号高位（原文只说“远程需要爆破”），卡内“按页对齐爆破低12 bit”措辞不精确但结论不误；exp中free(5)触发system(/bin/sh)的具体指针衔接以原文截图为准。path ctf/pwn 合法，无sources/URL残留。
url: /docs/ctf/pwn/ctf-pwn-snprintf-format-nul-bypass-tcache-overlap-freehook/
draft: false
kb_aliases:
- snprintf \x00 截断绕过
- '%39$c 输出零字节'
- 格式化字符串写堆溢出
- typo
- tcache unsorted 叠块 stdout 泄露
- free_hook 投毒 system
---

## 一句话结论

当 edit 功能把用户输入的 0x100 字节原样当作 `snprintf(heap_ptr, 大尺寸, 用户串, ...)` 的 format 时，payload 里的 `\x00` 会让 snprintf 提前截断，写不出完整的堆溢出数据；把每个需要写入的零字节替换成 `%39$c`（第 39 个可变参数恰好为 0，`%c` 输出一个 NUL 且 format 解析不中断）即可把完整 payload 写进堆块。typo 用这一招改掉 fd 位的 size，把块同时挂进 tcache 与 unsorted bin，部分覆写指针低两字节到 `_IO_2_1_stderr_+216` 泄露 libc，再 tcache 投毒 `__free_hook-8` 写入 `/bin/sh` 与 `system`，free 即 getshell（glibc 2.31，exp 完整可复现）。

## 原理

- **漏洞形态**：程序有 add/free/edit 三功能、无 show。edit 先把 0x100 字节 `read` 到栈缓冲，再 `snprintf(dst, size, s, 8)` 写入堆块——第三个参数 `s` 来自用户，直接作为 **format 字符串**（同时构成格式化字符串问题），而 `size` 参数无效（反编译显示为常量指针值，等效不限长）；堆块指针由 index 索引 `unk_4060` 数组取得。
- **为什么 `\x00` 会坏 payload**：snprintf 以 NUL 判定 format 结束；堆溢出 payload（如 `p64(0x4e1)`、指针地址）必然包含零字节，直接发送时 snprintf 在第一个 `\x00` 处停止，后面的数据根本不会写出，只能覆盖到截断点。
- **`%N$c` 零字节技巧**：`%39$c` 是位置参数格式符，把第 39 个可变参数按字符输出。x86-64 下 snprintf 从栈/寄存器读取可变参数，找一个值为 0 的槽位（本题第 39 个），`%39$c` 就向输出流写入一个 NUL 字节；与此同时 format 字符串本身不含 NUL，snprintf 解析会继续向后处理，直到攻击者手动追加的结尾 `\x00`。这样“输出中有零字节、format 中无零字节”，完整 payload 被原样写入堆块。
  - 等价地，任何能输出指定字节的格式符（如 `%c` 配合值为 0 的参数）都可用于该绕过；本题用 `%39$c`，偏移需按二进制实测。
  - 注意 positional 参数（`$`）会占用参数位置，payload 中其余 `%` 字符也要保持 format 合法或转义（本题 payload 为二进制数据，不含其它 `%`）。
- **堆布局与泄露**：add 会把 size 存于堆块 fd 位、edit 按该 size 读入，因此溢出改 size 即可获得任意大小的溢出写。exp 先制造一个超大块与 0xb0 小块的组合：free 后大块进 unsorted bin、小块留在 tcache，使同一地址同时被 tcache 与 unsorted 引用（`tcachebins 0xb0 [2] → <libc addr>`、`unsortedbin all → 同一 chunk`）；edit 在 fd 位置（读入时从 bk 开始覆盖）把 unsorted 链指针低两字节改为 `_IO_2_1_stderr_+216`（stdout/stderr 文件结构），再用 add 取得该块并写入 `0xfbad1800` 等伪造 flag 触发 IO 读，读回 libc 指针（本题偏移 `-0x1ec980` 得 libc base；远程需按页对齐爆破低 12 bit）。
- **getshell**：再改 size 制造新的 0xb0 块，tcache 投毒把 fd 写成 `__free_hook-8`（读入起点在 bk，故偏移 -8），先写入 `/bin/sh\x00` 到 `__free_hook-8`，再申请一块写 `system` 到 `__free_hook`，最后 free 含 `/bin/sh` 的块触发 `system("/bin/sh")`。
- **为什么成立**：glibc 2.31 既无 safe-linking（fd 可直接写指针）也保留 `__free_hook`；题目的“无 show”被 stdout/stderr 文件结构 IO leak 替代；snprintf 的 format 注入同时提供了截断绕过与越界写能力。

## 触发条件

- 目标为菜单式堆题（add/free/edit），edit 把用户输入作为 snprintf 的 format，且 destination 为堆块、长度限制失效或足够大。
- payload 必须包含零字节才能完成利用（改 size、写指针等），而直接发送会被 snprintf 截断。
- 栈上存在值为 0 的可变参数槽位，且能找到对应索引（本题 `%39$c`）。
- glibc 版本无 safe-linking（如 2.31），存在 tcache；`__free_hook` 可写。
- 无 show 时需要可用的泄露路径（本题为 tcache/unsorted 同块 + stdout 文件结构）；远程 ASLR 下部分覆写需要按页对齐爆破（本题最后两字节）。
- 程序保护全开（canary/NX/PIE/Full RELRO）不影响本链——利用点是逻辑溢出与 IO leak，不需要 ROP。

## 利用步骤

1. 构造 `replace()`：把 payload 中所有 `\x00` 换成 `%39$c`，并在末尾补 `\x00` 作为 format 终止符。
2. 堆排布：add 多个 0x98/0xa8 块；edit(0) 溢出改 size（如 `0x4e1`），free 若干块形成 unsorted bin 大块 + tcache 小块的同址叠块。
3. edit 在 fd/bk 位置部分覆写 unsorted 链指针低两字节到 `_IO_2_1_stderr_+216`；add 两次把伪造的 IO 结构块取出，写入 `p64(0xfbad1800)+p64(0)*3+b"\x00"` 触发 stdout 泄露，读回 libc 地址（减去已知偏移）。
4. 再次 edit 改 size，free 两个块形成新的 tcache 0xb0 链；edit 把 fd 改成 `__free_hook-8`。
5. add 取块写 `/bin/sh\x00` 到 `__free_hook-8`；再 add 取块把 `system` 写到 `__free_hook`（exp 中通过 `edit(11,p64(system),p64(system))` 落实）。
6. free 含 `/bin/sh` 的块，`__free_hook` 调用 `system("/bin/sh")` 拿 shell；交互执行 `ls` 验证（截图显示 shell 成功）。

## PoC

关键技巧（原文）：

```python
def replace(payload):
    return payload.replace(b'\x00', b'%39$c') + b'\x00'

# 示例：改 size 的 payload
payload = b'a'*0xa8 + p64(0x4e1)
edit(0, replace(payload), b'a')          # edit(0, size, content)

# 泄露：把链指针低 2 字节改为 _IO_2_1_stderr_+216
payload = b'a'*0xb0 + p64(0x421) + b'\x98\x26'
edit(1, str(0xc0), payload)

# 伪造 stdout 触发 IO leak
payload = p64(0xfbad1800) + p64(0)*3 + b'\x00'
edit(10, str(0xc0), payload)
libc_base = get_addr() - 0x1ec980

# 投毒 __free_hook
payload = b'a'*0xa0 + p64(0xb0) + p64(free_hook - 8)
edit(4, str(0xc0), payload)
add(5, 0x98)
payload = b'a'*0xa0 + p64(0xb0) + b'/bin/sh\x00'
edit(4, str(0xc0), payload)
add(11, 0x98)
edit(11, p64(system), p64(system))
free(5)
```

完整 exp 见原文（add/free/edit 封装 + gdb 调试截图：tcache 与 unsorted 同块、stderr+216 覆写、libc base 0x7ffff7dd5000、shell 交互）。

## 变体与关联

- 变体：`%N$c` 的 N 依二进制栈布局而定，可用 `%p` 泄漏先行确定哪个位置参数为 0；也可用 `%c` 搭配可控参数、或 `%s` 指向含零字节的地址等方式输出目标字节。
- 变体：无 safe-linking 的 glibc（≤2.31）上 tcache fd 可直接投毒；更新版本需处理 safe-linking 指针移位与 `__free_hook` 移除（改用 FSOP）。
- 关联 [[ctf-pwn-menu-uaf-heap-overflow-tcache-poison-freehook-system]]（同类 tcache 投毒 + free_hook 链，但入口是 UAF/常规堆溢出）、[[ctf-pwn-offbyone-tcache-stdout-leak-mprotect-orw-sandbox]]（无 show 时的 stdout 泄露 + 后续利用）、[[binary-pwn-stack-snprintf-return-length-read-overflow]]（snprintf 另一个方向的误用：返回值当 read 长度）、[[binary-pwn-heap-house-of-botcake-second-poisoning-io-leak-freehook]]（IO leak + 二次投毒 free_hook）。
- 边界：若程序没有把用户输入当 format（正常 `snprintf(dst,size,"%s",s)`）则无此绕过；若 format 过滤 `%` 或禁用位置参数，需要另找零字节写入方式（如 memcpy 前截断逻辑、多段写入）。

## 检测与防御

- 代码审计：禁止把用户输入直接作为 printf 族函数的 format（slient 直接 `snprintf(dst, size, user_input, ...)`），应使用 `"%s"`；同时校验 snprintf 的 size 参数与目标缓冲区真实大小。
- 堆元数据防护：升级 glibc 启用 safe-linking（2.32+）后 tcache/fastbin fd 被指针移位保护，直接投毒失效；使用 `_FORTIFY_SOURCE`、glibc 的 tcache double-free 检查可提高利用门槛。
- 泄露面：避免无 show 场景下可到达的 stdout/stderr 文件结构操作（本题利用 IO leak 绕过无 show）；对异常大 read/size 字段与堆块 size 篡改做运行时检测（如 glibc 的 chunk size 合理性检查）。
- 比赛/防御视角：该题的关键在“format 注入 + NUL 截断绕过”，检测 exp 时关注输入中大量 `%N$c` 与堆块 size 位被改写（`0x4e1/0x421` 等）的模式。
