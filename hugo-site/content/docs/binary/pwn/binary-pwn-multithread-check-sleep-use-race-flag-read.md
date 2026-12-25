---
id: binary-pwn-multithread-check-sleep-use-race-flag-read
title: 多线程条件竞争绕过文件名校验：file_read 线程 strstr 检查后 sleep 5 秒再 open，主循环重入改写全局 buf 读 flag
type: scenario
domain: binary
path: binary/pwn
technique: multithread-check-sleep-use-race-shared-buffer
tags:
- binary
- pwn
- race-condition
- toctou
- multithread
- shared-buffer
- file-read
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1158
  verified_at: '2026-12-13T13:12:35+08:00'
  notes: 已对照原文全文与15张图片核对；race2主循环全局buf重入+file_read线程strstr检查/sleep(5)/open流程、exp序列与读出flag的回显均与图片一致；同文game/jmp shellcode/SROP/二次读入溢出确认已有verified卡覆盖，无需另建
url: /docs/binary/pwn/binary-pwn-multithread-check-sleep-use-race-flag-read/
draft: false
kb_aliases:
- pwn 条件竞争
- 共享 buf 竞态
- 校验与使用竞争
- sleep 放大 TOCTOU
- 多线程读 flag
- race2
---

# 一句话结论

程序主循环每次选择 1 都把输入 read 进同一个全局 `buf`，再 `pthread_create` 一个 `file_read` 线程；该线程先 `strstr(buf,"flag")` 做黑名单检查，通过后 `sleep(5)` 才 `open(buf)` 并输出文件内容。在 5 秒窗口内让主循环重入、把 `buf` 改写为 `flag`，线程随后打开的就是未经检查的新内容，被禁文件即可被读取——检查与使用共享同一可变缓冲区的经典条件竞争。

# 原理

- **检查与使用分离**：`file_read` 里 `strstr(buf,"flag")` 检查的是全局 `buf` 的“当时内容”，而 `open(buf)` 使用的是 `sleep` 之后同一地址的“后来内容”。两者之间没有锁、没有把路径拷成本地快照，存在 TOCTOU 窗口。
- **共享全局状态 + 可重入**：`buf` 是全局变量，主循环（线程之外）能反复 `read` 覆盖它；每次选项 1 还会新建一个 `file_read` 线程，等于制造多个并发的“检查→睡眠→打开”序列，提高命中概率。
- **sleep(5) 放大窗口**：把本应只有微秒级的竞态窗口拉长到秒级，攻击者可以稳定地在窗口内完成改写；即使时序有偏差，多发几轮总能命中。
- **为什么不让检查失败**：若直接输入 `flag`，`strstr` 当场命中并打印 error；所以必须让线程先看到安全内容（如 `aaaaaaaaaaaa`）通过检查，再在它睡眠时改写。原文实测连续发送 `1`+`aaaaaaaaaaaa`、`1`+`aaaaaaaaaaaa`、`flag`、`flag` 即可稳定读出 flag，说明多个线程的交错里存在“检查安全内容、打开 flag”的组合。
- **危害**：绕过应用层文件名黑名单读取任意可读文件（flag、配置、密钥），在 pwn 题中直接得分；真实程序中同类代码即任意文件读取。

# 触发条件

- 二进制把“文件名黑名单检查 + 文件读取”放在独立线程里，检查与 `open` 之间共享全局缓冲区，中间有可观察延迟（sleep/阻塞 I/O）。
- 主循环或其他线程能在该延迟内再次写入同一缓冲区，且没有互斥锁或路径快照。
- 目标文件路径已知，编译进程对其有读权限。

# 利用步骤

1. 逆向 `main` 与 `file_read`：确认全局 `buf` 地址、检查条件（`strstr(...,"flag")`）、`sleep` 位置、线程创建点与循环读入路径。
2. 设计交互序列：先发送选项 1 + 不含关键字的路径，让线程通过检查并进入 sleep；随后发送 `flag` 覆盖 `buf`，并重复触发多个线程覆盖不同交错顺序。
3. 用 pwntools 脚本批量发送（见 PoC），接收输出；若未命中，增加重复次数/并发连接。
4. 得到文件内容（flag）。

# PoC

```python
from pwn import *
context(os="linux", arch="amd64", log_level="debug")
io = process("./race2")          # 或 remote(host, port)
io.sendline(b"1")
io.sendline(b"aaaaaaaaaaaa")     # 不含 flag，通过 strstr 检查
io.sendline(b"1")
io.sendline(b"aaaaaaaaaaaa")
io.sendline(b"flag")             # 在 sleep 窗口内改写全局 buf
io.sendline(b"flag")
io.interactive()
```

原文实测该序列可从被禁文件名 `flag` 读出文件内容。

# 变体与关联

- **窗口放大变体**：把 `sleep` 换成阻塞网络读、慢速磁盘 I/O、条件等待，同样形成秒级窗口。
- **同族思路**：[[binary-pwn-tcp-send-buffer-block-toctou-race-window]]（用 TCP 发送缓冲区阻塞放大服务端 TOCTOU 窗口，属“拉长竞态窗口”的另一场景）；多线程堆竞态见 heap 目录下 race 类卡。
- **防御视角**：检查后应拷贝路径快照并在同一临界区内完成检查与打开（或直接 `openat` 后用 fd 校验），不要在线程间共享可变路径缓冲。

# 检测与防御

- **修复**：黑名单检查与 `open` 在同一锁内完成，或检查前把路径复制到局部变量并只使用该副本；更彻底的是文件名白名单 + `openat` 后校验 `fstat`/路径，避免“检查名字、使用名字”分离。
- **加固**：不在多线程间共享全局用户缓冲；对并发请求做串行化或每次分配独立缓冲。
- **检测**：同一功能存在高频并发调用、日志中出现“检查时与打开时文件名不同”的痕迹；二进制审计关注 `strstr`/黑名单后紧跟 `sleep`/阻塞调用再 `open` 的模式。
