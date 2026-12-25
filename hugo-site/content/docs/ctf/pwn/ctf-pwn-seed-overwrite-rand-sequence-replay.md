---
id: ctf-pwn-seed-overwrite-rand-sequence-replay
title: pwn 猜数校验绕过：栈溢出覆写 rand 种子为 0/已知值，用同版本 libc 复现随机序列
type: scenario
domain: ctf
path: ctf/pwn
technique: seed-overwrite-rand-sequence-replay
tags:
- pwn
- ctf
- prng
- rand
- srand
- seed-overwrite
- stack-overflow
- ctypes
- prediction
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1119
  verified_at: '2026-12-13T05:08:56+08:00'
  notes: 已通读全文并逐张核对 14/14 图片（01/07/11 读缩小版）：dice_game main 中 buf[55]@rbp-0x50、seed@rbp-0x10、先 seed=time(0) 后 read 0x50 再 srand、sub_A20 rand()%6+1、sub_B28 读 flag 均与卡内一致；srand(0) 与 srand(1) 及未播种默认态等价（glibc seed==0 按 1 处理）正确；固定种子 0x39 首个输出 1956681178、ez_game seed=1/20001 轮/alarm(15) 限时预计算等变体与截图相符；dedup_review 理由成立：与既有时间种子卡触发条件/利用点/PoC 明显不同，独立成卡合理；无比赛名与泄漏字段
url: /docs/ctf/pwn/ctf-pwn-seed-overwrite-rand-sequence-replay/
draft: false
kb_aliases:
- 覆写随机数种子
- seed 变量溢出
- srand(0) 等价 srand(1)
- 默认 rand 状态复算
- 猜数游戏绕过
- ctypes 复现 rand
---

## 一句话结论

当程序先取 `time(0)` 存入栈上的 seed 变量、随后才 `read` 用户输入并调用 `srand(seed)`，而读取长度能覆盖到 seed 时，可以把 seed 覆写成 0 或任意已知值，让服务端随机序列完全确定；glibc 中 `srand(0)` 与 `srand(1)` 等价、也等于新加载 libc 未调用 srand 时的默认状态，因此本地用 `ctypes` 加载同版本 `libc.so.6` 直接 `rand()` 即可复现每轮 `rand()%N+1` 的答案，通过全部猜数轮次后进入后门/胜利函数。

## 原理

- **顺序决定可控性**：示例 main 中 `buf[55]` 位于 `rbp-0x50`，`seed` 位于 `rbp-0x10`；先 `seed[0] = time(0)`，再 `read(0, buf, 0x50)`——0x50 字节恰好越过 buf 覆盖到 seed，之后才执行 `srand(seed[0])`。因此时间种子被攻击者的数据覆盖，随机数不再依赖真实时间。
- **srand(0) 的特殊语义**：glibc `srandom_r` 在种子为 0 时按 1 处理（`if (seed == 0) seed = 1;`），所以 `srand(0)` 的序列与 `srand(1)` 完全相同；而一个新加载、尚未调用 srand 的 libc，其 `rand()` 默认状态也正是 seed=1 的序列。故本地对同版本 libc 直接调用 `rand()`（无需 srand）即可与服务端 `srand(0)` 对齐。
- **确定性算法**：glibc `rand()` 是固定实现（TYPE_3 加法反馈生成器）；只要种子相同、libc 版本相同，输出序列逐位一致。判断点 `rand() % 6 + 1`（或 `%7+1`）在本地逐轮计算后发送即可全过。
- **为什么用溢出而不是猜时间**：时间种子需要与服务器同一秒、还受网络延迟影响；覆写 seed 后与之无关，稳定性只取决于本地 libc 与目标是否同版本，失败概率大幅降低。
- **利用收益**：示例 dice_game 在 Full RELRO + PIE 下只缺一个 canary 也没有：溢出仅用于改 seed，赢满 50 轮后程序调用 `sub_B28` 直接读 flag；同类题赢满轮次后是 `system("/bin/sh")` 后门。
- **大轮数场景**：另一例固定 `seed = 1`、循环 20001 次 `rand()%7+1` 且 `alarm(15)` 限时：必须先在本地预计算全部答案，然后连接后连续 `sendline`、不逐轮等待回显，才能在超时内完成。

## 触发条件

- seed 变量与可溢出缓冲区位于同一栈帧；`read`/`gets` 长度足以覆盖 seed，且 `srand(seed)` 在读取之后调用。
- 校验使用 `rand()%N+1` 等确定性变换，轮数固定且可全部预计算。
- 本地能获得与目标同版本的 `libc.so.6`（或确认 glibc rand 实现一致）。
- 轮数大时需满足时间限制（预计算 + 批量发送）。

## 利用步骤

1. 反编译确认：seed 的栈偏移、缓冲区偏移、read 长度、`srand` 与 `read` 的先后顺序。
2. 构造 payload：填充到 seed 偏移后写入 `p64(0)`（或任意选定的种子值）。
3. 本地 `libc = ctypes.CDLL('./libc.so.6')`；对 seed=0 可直接 `libc.rand()`（默认状态），对其它种子先 `libc.srand(seed)`；按题目公式（如 `%6+1`）预计算全部轮次答案。
4. 发送 payload，然后按顺序发送每轮答案；赢满后触发胜利函数（读 flag 或 getshell）。
5. 轮数多、限时紧时：所有答案在连接前算好，连接后循环 `sendline` 不等待提示/回显；必要时一次性拼接大块数据发送。

## PoC

```python
from pwn import *
from ctypes import CDLL

libc = CDLL('./libc.so.6')          # 与目标同版本
# seed 被覆写为 0：srand(0) == srand(1) == 未 srand 的默认状态
answers = [libc.rand() % 6 + 1 for _ in range(50)]

p = remote(host, port)
p.sendlineafter(b'name', b'a' * 0x40 + p64(0))   # 覆写 seed 为 0
for a in answers:
    p.sendlineafter(b'point(1~6):', str(a).encode())
p.interactive()
```

```python
# 固定种子 + 大轮数（如 srand(1)、20001 轮、15 秒限时）：先算后发，不等待回显
libc.srand(1)
answers = [libc.rand() % 7 + 1 for _ in range(20001)]
p = remote(host, port)
p.sendlineafter(b'username:', b'a' * 8)
for a in answers:
    p.sendline(str(a).encode())
p.interactive()
```

## 变体与关联

- 变体：源码固定种子（如 `srand(0x39)`、`srand(1)`）时无需覆写，直接用同一值本地复算（固定种子下首个输出可作为指纹，如 0x39 → 1956681178）。
- 变体：时间种子 `srand(time(0))` 时用 `libc.time(0)` 同秒复算，远程按 time±N 重试（详见关联卡）。
- 变体：种子由上一次 `rand()` 派生（如 `srand(rand()%3 - const)`），按同样的派生链本地重放即可。
- 变体：超多轮次 + 限时用"预计算 + 连续发送、不读回显"的吞吐优化；也可批量拼接发送减少 syscall/往返。
- 关联：[[ctf-pwn-srand-time-rand-sequence-prediction]]（时间种子 + ctypes 同秒复算）。
- 关联：[[crypto-prng-glibc-rand-small-seed-bruteforce]]（小种子空间逐值爆破）。
- 关联：[[crypto-prng-glibc-rand-output-sequence-prediction]]（不可知种子时从 ≥31 个连续输出反推状态）。
- 边界：目标 glibc 与本地版本不同、或程序在每次校验前重新 srand（序列不连续）时失配；win 函数不存在时仍需正常漏洞利用。

## 检测与防御

- 防御：安全相关随机数使用 `getrandom`/`/dev/urandom`（CSPRNG），不要用 `rand()`；不要使用秒级时间作为种子；seed 不要放在可被溢出的栈帧里，读取后重新生成。
- 检测：程序中出现 `srand(time(0))`/固定种子 + `rand()` 做校验；同一连接内大量猜数成功；栈溢出覆盖 seed 的痕迹（如种子恒为 0）。
