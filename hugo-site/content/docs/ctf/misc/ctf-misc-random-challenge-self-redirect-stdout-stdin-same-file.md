---
id: ctf-misc-random-challenge-self-redirect-stdout-stdin-same-file
title: 同文件自回灌绕过随机挑战校验：./prog > f < f 让程序的 stdout 随机数经同一文件读回 stdin 通过 memcmp 后读取目标文件
type: scenario
domain: ctf
path: ctf/misc
technique: challenge-response-self-redirect-stdout-stdin
tags:
- linux
- shell
- redirection
- file-descriptor
- challenge-response
- bypass
- misc
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1448
  verified_at: '2026-12-21T01:56:53+08:00'
  notes: 已对照原文全文与 flag-reader.c 源码核对：SYS_getrandom 写 16 字节到 stdout、setuid/seteuid(1337)、alarm(1)、read(0,$val,16)、memcmp(rnd,val,16)、通过后 open(argv[1]) 输出；原文用 ./flag-reader > /var/tmp/<file> < /var/tmp/<file> /flag 同一文件自回灌（/tmp 不可用、/var/tmp 可写）。卡内 random challenge 指随机挑战-应答校验（challenge-response），非题名/比赛名；无题名/比赛名/作者/flag 原值（/flag 为文件路径）。dedup 唯一 related（内存破坏改 stdin->_fileno 卡）非同链，保留。未本地复跑。
url: /docs/ctf/misc/ctf-misc-random-challenge-self-redirect-stdout-stdin-same-file/
draft: false
kb_aliases:
- stdout 重定向回灌 stdin
- 同一文件 > f < f 自读
- 随机数 memcmp 校验绕过
- alarm 限时挑战 重定向绕过
- self redirect echo back challenge
---

## 一句话结论

当小工具先向 stdout 写出 n 字节随机数、紧接着从 stdin 读 n 字节并用 `memcmp` 比对、相等后才以自身（可能 setuid 的）权限打开 argv[1] 打印文件，且用 `alarm(1)` 限制交互时间时，只要在 shell 里以 `> /var/tmp/x < /var/tmp/x` 把同一文件同时接为它的 stdout 与 stdin，程序写下的随机数就落在文件开头，随后的 read 从同一文件偏移 0 读回的正是这 n 字节，校验恒通过，无需读取挑战再回填。

## 原理

- 两个 fd 指向同一 inode 但各有独立文件偏移：`> f` 以写方式打开/截断文件（fd 1，偏移 0）；`< f` 以读方式打开同名文件（fd 0，偏移 0）。
- 程序 `write(1, rnd, 16)` 返回时 16 字节已写入文件，fd 1 偏移变为 16；随后 `read(0, val, 16)` 从 fd 0 偏移 0 读取，拿到的就是刚才写下的 16 字节，`memcmp(rnd, val, 16) == 0` 必然成立。
- shell 重定向按从左到右顺序建立：`> f` 先创建/截断文件，`< f` 再打开已存在的同一路径；`< f > f` 顺序同样可用（`>` 截断发生在程序 read 之前）。
- 前提是程序用裸 `write(1, ...)`（不经 stdio 缓冲）或在 read 前已 flush：若用 `printf` 且未 flush，数据还在用户态缓冲区时 read 已抢先执行，会比对失败（可 `stdbuf -o0` 验证）。
- `alarm(1)` 与 setuid 都挡不住：整个过程在单个进程内完成，无网络往返、无需人工交互；通过后程序用自身权限 `open(argv[1])` 输出目标文件。

## 触发条件

- 程序逻辑：输出随机挑战 → 读回同长输入 → `memcmp` → 通过后打开 argv[1] 指向的文件并输出（常见于用"读回自证"保护敏感文件的 SUID 小工具）。
- 攻击者已能在 shell 中直接启动该程序并提供参数（例如先拿到了 Web RCE/shell）。
- 程序的挑战输出在 read 之前已进入文件（裸 write 或已 flush）。
- 存在当前用户可写的目录用于放交换文件（原文环境 `/tmp` 不可用，`/var/tmp` 可写）。

## 利用步骤

1. 拿到 shell 后确认可写目录：原文环境 `/tmp` 不可读不可用，`/var/tmp` 可写。
2. 选一个交换文件名，如 `/var/tmp/x`。
3. 以同一文件同时重定向 stdout 与 stdin 运行目标程序，argv[1] 传想读的文件：`./reader > /var/tmp/x < /var/tmp/x /flag`。
4. 程序写出的随机数被自己读回，校验通过，目标文件内容输出到 stdout（即响应/终端）。

## PoC

```bash
# 目标程序逻辑（伪代码）：
#   write(1, rnd, 16); read(0, val, 16);
#   if (memcmp(rnd, val, 16) == 0) { open(argv[1]); read; write(1, ...); }
./reader > /var/tmp/x < /var/tmp/x /flag
```

```c
/* 关键逻辑示意（原文程序结构） */
alarm(1);
write(1, &rnd, sizeof(rnd));
read(0, &val, sizeof(val));
if (memcmp(rnd, val, sizeof(rnd)) == 0) { /* open(argv[1]) 并输出 */ }
```

## 变体与关联

- **变体（交互自动化）**：无法用同一文件时，用 `pexpect`/`expect`/pty 在 alarm 窗口内读出挑战并立即回写（跨网络基本来不及，本地 pty 可行）。
- **变体（其他 fd）**：挑战写到其他 fd（如 stderr=2）时，改为对相应 fd 做同一文件重定向即可（如 `2>f 0<f`）。
- **关联**：获得 shell 的前置链见 [[web-php-rce-putenv-http-headers-shellshock-bash-c-whitelist-bypass]]；SUID 程序其他 fd 利用见 [[pentest-privilege-escalation-suid-inherited-privileged-fd-leak]]。

## 检测与防御

- 设计上不要用"回显随机数再读回"作为防自动化/访问控制依据：它只能区分非交互执行与交互执行，无法区分人与脚本。
- 敏感文件用内核权限（属主/ACL）保护，不放在任何 SUID 小工具可读的路径；撤掉不必要的 SUID 位。
- 检测：`/proc/<pid>/fd/0` 与 `/proc/<pid>/fd/1` 指向同一 inode；`strace` 中出现同一文件的 write 紧跟 read；对 SUID 工具传参中包含与重定向同名的临时文件可告警。
