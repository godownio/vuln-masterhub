---
id: ctf-pwn-negative-throw-index-shift-overwrite-filename
title: 牌类游戏 throw_id 校验缺下界（且首轮放行 0）：负下标 cards[throw_id-1]=cards[throw_id] 把数组整体前移，将卡片字符推入紧邻其前的 .bss 文件名缓冲区
type: scenario
domain: ctf
path: ctf/pwn
technique: negative-throw-index-shift-array-overwrite-bss-filename
tags:
- ctf
- pwn
- negative-index
- oob-write
- array-shift
- bss
- game-logic
- filename-overwrite
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1398
  verified_at: '2026-12-19T23:04:30+08:00'
  notes: 已对照原文核对：第一轮 throw_id<=card_cnt && throw_id>=0 放行 0、第二轮仅 throw_id<=card_cnt 允许负数、cards[throw_id-1]=cards[throw_id] 前移循环、.bss 中 fl4g 紧邻 cards 且可用牌面字符 a/g 改写为 flag、配合 admin 登录 user_num=0 触发 print_flag 均与原文一致；exp 中 -5 与 login payload 与原文一致。
url: /docs/ctf/pwn/ctf-pwn-negative-throw-index-shift-overwrite-filename/
draft: false
kb_aliases:
- 负下标移位数组前移
- throw_id 缺 >= 0 校验
- cards[-1]=cards[0] 越界写
- 数组前驱全局变量被覆盖
- negative index shift overwrite bss
---

## 一句话结论

卡牌游戏在生命值不足必须弃牌时用 `scanf("%d", &throw_id)` 选牌号：第一轮校验 `throw_id <= card_cnt && throw_id >= 0` 把 `throw_id = 0` 放行（`cards[-1] = cards[0]` 越界一字节），第二轮（`throw_cnt > 1`）只校验 `throw_id <= card_cnt` 连 `>= 0` 都没有——允许任意负下标，随后的前移循环 `cards[throw_id-1] = cards[throw_id]` 会把整段数组向下平移，让牌面字符（`a`/`g`/`p`）写进紧邻 `cards` 之前 `.bss` 的全局文件名缓冲区（把 `fl4g` 改成 `flag` 去开真文件）。

## 原理

- 弃牌逻辑（反编译结构）：
  ```c
  if (card_cnt > health) {
      throw_cnt = card_cnt - health;
      // 第一轮：允许 0
      do { scanf("%d", &throw_id); } while (!(throw_id <= card_cnt && throw_id >= 0));
      --card_cnt;
      while (throw_id <= card_cnt) { cards[throw_id - 1] = cards[throw_id]; throw_id++; }
      if (throw_cnt > 1) {
          // 第二轮：缺 throw_id >= 0
          do { scanf("%d", &throw_id); } while (throw_id > card_cnt);
          --card_cnt;
          while (throw_id <= card_cnt) { cards[throw_id - 1] = cards[throw_id]; throw_id++; }
      }
  }
  ```
  `throw_id=0` → `cards[-1] = cards[0]` 覆盖数组前一字节；第二轮 `throw_id` 可为任意负数（如 -5），循环从负下标一路把 `cards[throw_id..card_cnt]` 全部左移一格（`cards[k-1] = cards[k]`），覆盖到 `cards` 之前的内存。
- `.bss` 布局：`fl4g dd`（4 字节文件名，初始 `fl4g`）位于 `0x6031F0`，紧随其后 `char cards[]` 位于 `0x6031F8`；`print_flag` 会由 `fl4g` 构造 `file[4]`（`file[1..3]=fl4g[1..3]` 等）并 `open(file)` 读内容输出。负下标平移把牌面字符推进 `fl4g` 附近，就可把要打开的文件名改掉（需要字符 `a` 与 `g`，恰好牌面里有 `a`、`g`、`p` 三种卡片，可用来覆盖原名字中的 `4g` → `ag`，即 `fl4g` → `flag`）。
- 前置条件：`print_flag` 里的 `if (!user_num)` 只有在用 `admin` 登录（`user_num = 0`，见关联哨兵卡）才成立，才会执行到构造文件名并读文件；然后只要让牌面字符经若干次负下标平移落到文件名位置即可。
- 因为牌堆/出牌按游戏进程随机，需要按策略选择血多的开局以活得久、并在出现 Attack 卡时发负下标，多跑几次等牌序凑出所需字符位置。

## 触发条件

- 程序读入玩家输入的整数下标并做数组操作，下界面校验缺失/只做上界校验（`if (id <= n)` 而非 `id >= 0 && id <= n`）。
- 被操作数组在 `.bss`/`.data` 中紧邻另一个会被后续读取的全局缓冲区（文件名、路径、指针、长度等）。
- 数组元素值可控（本例为牌面字符 `a`/`g`/`p`），并通过「`arr[k-1]=arr[k]`」式整体移位扩大写入范围。
- 读取该被覆盖缓冲区需要先满足另一条件（如 `user_num==0`），可用配套漏洞/正常流程达成。

## 利用步骤

1. 反编译游戏主循环，定位弃牌分支与两次 `scanf("%d", &throw_id)`：注意第一轮条件里有 `>= 0` 但放行 0，第二轮只有 `throw_id <= card_cnt`。
2. 在 `.bss`/`.data` 看 `cards` 的相邻符号：前一个全局变量是什么（名为 `fl4g` 的 4 字节文件名、还是函数指针/长度）；本例是文件名字符串，`print_flag` 会 `open` 它。
3. 计算负下标能覆盖多远：`cards` 与 `fl4g` 相距 8 字节，`throw_id` 取 -1..-8 之间可将牌面字节写到 `fl4g` 的各个字节。
4. 写 pwntools 自动玩：选血多的开局；监听 `throw` 提示，有 `Attack` 牌时按偏移发送负下标（如 `-5`）连续几次把 `a` 推进 `4` 位置，再等 `g` 落在正确位置；或按固定策略多试几次等随机牌序。
5. 触发读文件：以 `admin` 登录（`b'admin' + b'\x00'*4` 覆盖哨兵让 `user_num=0`，见关联卡）进入 `print_flag`，此时 `open("flag")` 成功并打印内容。

## PoC

```python
from pwn import *

io = remote(host, port)     # 或 process('./game')
# 1) 打到需要弃牌（throw）的提示：选血最多的开局并正常出牌
# 2) 第二轮弃牌校验只判 throw_id <= card_cnt，缺 >= 0：
io.sendlineafter(b'put the e_card number you want to throw\n', b'-5')
#    负下标进入 cards[k-1]=cards[k] 前移循环，把 cards 的字节整体往 fl4g 方向挪
# 3) 经过若干次负下标移位，把 'a'/'g' 牌面字符写进 .bss 的 4 字节文件名缓冲（fl4g -> flag）
# 4) 用 admin 登录令 user_num=0（配套哨兵卡），触发 print_flag 打开 flag 文件
io.sendlineafter(b'input your name\n', b'admin' + b'\x00' * 4)
io.interactive()
```

## 变体与关联

- 关联：[[ctf-pwn-sentinel-byte-loop-start-scanf-admin-login]]（同一程序的前置：9 字节 name 清零循环下界哨兵 → `user_num=0` 才进入 `print_flag`）。
- 关联：[[binary-pwn-stack-scanf-negative-index-global-data-zero-flag]]（scanf 负下标写全局变量绕过条件，同为「负下标 + 全局 .data 覆盖」）。
- 关联：[[ctf-pwn-length-overflow-index-negative-got-close-jmp-shellcode]]、[[ctf-pwn-array-tail-offbyone-overwrite-loop-index-libc-leak-rop]]（下标/索引越界的利用）。
- 变体：`while (id <= n) { arr[id-1] = arr[id]; ++id; }` 式左移会让 `[id-1, n-1]` 全部被 `[id, n]` 覆盖；若目标变量在数组之后，可改为用 `id > n` 的越过上界（或正向移动 `arr[id+1]=arr[id]`）。
- 变体：要写入的字节不可控时，看数组元素是否来自可控输入（用户名、牌面、字母表轮转等），也可只看能否把某个计数/长度清零/改大。
- 边界：若相邻不是字符串而是指针或函数指针，需结合程序可执行地址/堆地址；若能写但需要特定值，可以暴力等随机输入位。

## 检测与防御

- 代码审计：所有读入整数当数组下标的 `scanf("%d",&id)` 都要检查是否同时判 `id >= 0` 与上界；注意 `do{...}while(cond)` 的取反逻辑（`id <= n && id >= 0` 放行 0 是经典 off-by-one）。
- 修复：用无符号类型或有符号比较 `if (id < 0 || id >= count) break;`；下标基准从 0 开始避免 `id-1`；数组拷贝用 `memmove`+显式边界。
- 检测特征：用户输入负数后程序继续运行未报错；数组前一个全局对象被改（文件名字符串/长度变化）；`.bss` 中数组紧贴字符串/指针。
