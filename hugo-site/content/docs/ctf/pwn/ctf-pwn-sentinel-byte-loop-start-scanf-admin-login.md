---
id: ctf-pwn-sentinel-byte-loop-start-scanf-admin-login
title: 登录循环下界取自输入缓冲末字节哨兵：name[8]=1 + scanf("%9s") 写满 9 字节把哨兵清零，下标从 0 起匹配 users[0]=admin 并使 user_num=0
type: scenario
domain: ctf
path: ctf/pwn
technique: sentinel-byte-loop-start-scanf-admin-login
tags:
- ctf
- pwn
- scanf
- off-by-one
- index
- login
- auth-bypass
- stack
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1398
  verified_at: '2026-12-19T23:04:27+08:00'
  notes: 已对照原文核对：signin 中 name[8]=1 作 for 循环初值、scanf("%9s") 允许写满 9 字节、发送 admin+4 个 NUL 使 name[8]=0 从 i=0 匹配 users[0]=admin 并置 user_num=0、print_flag 的 if(!user_num) 保护均与原文一致；PoC 为按原文 payload 写的示意脚本。
url: /docs/ctf/pwn/ctf-pwn-sentinel-byte-loop-start-scanf-admin-login/
draft: false
kb_aliases:
- 哨兵字节作循环下界
- name[8]=1 被 %9s 覆盖
- scanf %9s 写满清零哨兵
- 下标从 0 开始命中 admin
- 0 字节压哨兵
---

## 一句话结论

登录函数把输入缓冲 `name[9]` 的最后一个字节 `name[8]` 预置为 1，并把它**当作查找循环的起始下标**（`for(i = name[8]; i <= user_cnt; ++i)`），本意是从下标 1 开始跳过 `users[0] = admin`；但随后 `scanf("%9s", name)` 允许写满 9 个字节，于是发送 9 字节 `admin\x00\x00\x00\x00` 会把 `name[8]` 清零——循环从 `i = 0` 开始，`strcmp` 命中 admin 并通过异常路径把全局 `user_num` 赋值 0，进而打开另一函数里 `if (!user_num)` 保护的读 flag 分支。

## 原理

- 反编译（amd64）：
  ```c
  char name[9]; getchar(); name[8] = 1;
  puts("input your name"); scanf("%9s", name);
  for (i = name[8]; i <= user_cnt; ++i)
      if (!strcmp(name, &users[24 * i])) {
          printf("Welcome! %s\n", ...);
          user_num = i;
          return ...;
      }
  puts("no such one!"); login(); return ...;
  ```
- `name[8] = 1` 被当作循环起点：通常 `users[0]` 是 admin（不允许通过普通登录用），所以从 1 开始；这同时也是一个「哨兵 byte」。然而 `scanf("%9s")` 的宽度 9 允许写入 9 个非空白字符 + 结尾 NUL：输入 9 个字节 `admin` + 4 个 `\x00` 时，`name[0..8]` = `a d m i n 0 0 0 0`，结尾 NUL 落在 `name[9]`（数组外，破坏的是填充/相邻对齐字节，不影响 canary——此处未触及）。
- `scanf` 读取的是原始字节流（NUL 不是空白，故 4 个 `\x00` 都被当作字符读入）；`strcmp(name, users[0])` 在第一个 NUL 处终止，看到的就是 `admin`，于是命中 i=0，`user_num = 0`。
- 之后 `user_num == 0` 满足 `if (!user_num)` 的判断（未登录/默认值应为非 0，如 -1 或别的编号），允许进入 flag 相关函数（本篇是构造文件名并读文件输出）。

## 触发条件

- 程序中存在「循环/数组下标起点由输入缓冲区的某个字节预先赋值」的模式（如把 `buf[N] = k` 后再用 `buf[N]` 作循环变量初值）。
- 读入该缓冲区的格式化输入宽度**大于等于**该哨兵字节的下标（如 9 字节数组用 `%9s`，允许写到 `name[8]`）。
- 能向 scanf 发送含 NUL 的 9 字节 payload（通过 socket/stdin 原始字节）。
- 哨兵清零后的下标 0 恰好对应一个被保护/特殊账号或 `user_num=0` 能解锁下游代码。

## 利用步骤

1. 反编译登录函数，注意 `name[8] = 1` 紧接 `scanf("%9s", name)`，并确认下面 `for (i = name[8]; ...)` 中 i 初始值来自该字节。
2. 确认 `users[0]` 是 admin（在数据段/初始化里查看 `users` 数组内容）。
3. 在输入 name 处发送 9 字节：`b'admin' + b'\x00' * 4`（不能带空格/换行作为第 10 字节；若 scanf 之后有残留换行由 `getchar()` 处理）。
4. 观察是否打印 `Welcome!` 并继续流程；此时 `user_num == 0`，进入需要该条件的 flag 函数。
5. 若登录流程要求先选菜单，按程序提示到达登录函数后再发送上述 payload。

## PoC

```python
from pwn import *

p = process('./chall')            # 实际交互时按菜单提示走到 name 输入
p.sendlineafter(b'input your name\n', b'admin' + b'\x00' * 4)   # 9 字节：第 9 字节 0 覆盖 name[8] 哨兵
p.interactive()
```

## 变体与关联

- 关联：[[binary-pwn-stack-scanf-negative-index-global-data-zero-flag]]（scanf 下标越界改全局变量）、[[ctf-pwn-elo-negative-score-zero-extension-leaderboard]]（业务逻辑条件绕过后拿 flag）。
- 关联：[[ctf-pwn-negative-throw-index-shift-overwrite-filename]]（同一程序的另一半：负下标移位修改文件名缓冲区，需本卡的 user_num=0 前置）。
- 变体：哨兵在 `name[N-1]` 而宽度是 `%Ns` 时同理；若宽度是 `%8s`（写不足哨兵），则考虑用结尾 NUL 落在 `name[8]` 的做法：发送恰好 8 个字符，`scanf` 的 NUL 会写 `name[8]`（若数组正好 8 字节/或宽度是 `%8s` 在 9 字节数组中则 NUL 落 `name[8]`）。
- 变体：哨兵值不一定是 1；也可能用 `buf[len]` 存长度，输入单字节 0 使长度变 0 造成越界或跳过。
- 边界：若循环用有符号比较且把哨兵改大（非 0）会越界读 `users` 数组，注意可能 crash 或泄漏，需结合程序上下文。

## 检测与防御

- 代码审计信号：`buf[N] = 常量; scanf("%Ns", buf); for (i = buf[N]; ...)` 或把数组最后一个字节当循环初值/长度均可疑；`%Ns` 的 N 与数组大小相等时必写越界一字节。
- 修复：循环起点用常量 0 加跳过逻辑（`if (users[i].flags & ADMIN) continue;`），不要复用输入缓冲里的字节；scanf 宽度改为 ≤ 数组大小-1（`%8s`）并检查返回值；对输入 NUL 字节做清理（如 `memchr`/按实际长度处理）。
- 检测特征：输入中含 NUL 字节后仍触发 `Welcome! admin`；登录函数中 `scanf` 写宽与缓冲长度相差 1。
