---
id: ctf-pwn-srand-seed-returned-as-cash-predict-rand
title: 随机种子随返回值泄漏：srand(seed) 后把 seed 当初始资金返回，本地 srand(cash) 复算 rand() 序列连胜
type: scenario
domain: ctf
path: ctf/pwn
technique: srand-seed-returned-predict-rand-sequence
tags:
- ctf
- pwn
- prng
- srand
- rand
- seed-leak
- predict
- glibc
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1415
  verified_at: '2026-12-20T08:57:20+08:00'
  notes: 按原文核对：get_rand 取 /dev/urandom 后 %5000、srand(seed) 并 return seed，返回值即初始资金；exp 取 rand 第1/3/5 次输出与 rand[6]+1 与原文一致；已修正关联卡 wikilink 断链。原文无受影响版本标注，未设置。
url: /docs/ctf/pwn/ctf-pwn-srand-seed-returned-as-cash-predict-rand/
draft: false
kb_aliases:
- srand 种子泄漏
- 种子即返回值
- 初始资金即随机种子
- srand seed 可预测
- get_rand 种子预测
- rand 序列复算
---

## 一句话结论

当服务端函数 `get_rand()` 从 `/dev/urandom` 取随机数后执行 `seed = seed % 5000; if (seed < 0) seed *= -1; srand(seed); return seed;`，并把返回值作为用户初始资金回显时，回显的 cash 就是 srand 的种子（0~4999）；攻击者本地用同版本 libc `srand(cash)` 后按顺序 `rand()`，即可准确预测靠后校验所用的每个随机数并连赢多轮，进入下一阶段拿 flag。

## 原理

- `srand(seed)` 把种子写入 glibc 的随机数发生器状态，之后 `rand()` 的序列完全由 seed 决定（glibc 用 TYPE_3 线性同余加法反馈，跨进程确定）。
- 本弱点不在“种子空间小”（5000 个可爆破），而在**种子被直接返回**：`return seed` 的值经 `% 5000` 后作为初始资金 `$xxxx` 打印给玩家，玩家拿到的数字就是 srand 的参数，可直接本地复算，不需要时间同步或爆破。
- 程序后续每轮“猜数字”的正确答案都来自同一 `rand()` 序列（如 `rand() % N + 1`），因此只要按轮次顺序取本地输出的对应行（原文 exp 取第 1、3、5 次输出）即可全部命中。
- 关键前提是与目标同一 libc 实现：`./rand <balance>` 小工具调用 `srand(atoi(argv[1]))` 后连续打印 `rand()`（或 `rand()%N+1`），在相同 glibc 下与服务端序列一致。

## 触发条件

- 服务端用 `srand(seed)` + `rand()` 生成游戏/校验用的“随机”值，且种子通过返回值/初始资金/提示等渠道泄露。
- 猜测或校验逻辑依赖同一 `rand()` 序列（固定调用顺序）。
- 攻击者能与目标使用同版本 libc（本地复算），并能可靠解析初始资金。

## 利用步骤

1. 连上服务，读取初始资金（如 `\$(\d{1,4})` 匹配到的数字），它就是 srand 的种子。
2. 本地编译小工具：`int main(int c,char**v){ srand(atoi(v[1])); for(int i=0;i<8;i++) printf("%d\n", rand()%100+1); }`（具体取模按题目确定）。
3. 用初始资金调用 `./rand <cash>`，记录输出序列。
4. 按题目交互顺序在每轮输入对应输出（原 exp 取第 1、3、5 个 `rand()` 输出）赢得前三轮；进入需要溢出配合的阶段后，最终猜数取第 7 个输出 `rand[6]+1`。
5. 收到服务端返回的 flag。

## PoC

```python
#coding:utf-8
import re, subprocess
from pwn import *

sh = remote(HOST, PORT)
m1 = sh.recvuntil('> ')
balance = re.findall(r'\$(\d{1,4})', m1)[0]          # 回显的初始资金即 srand 种子
rand = subprocess.check_output(['./rand', balance]).split('\n')
sh.sendline('1'); sh.recvuntil('> '); sh.sendline(rand[0])   # 第 1 轮
sh.recvuntil('> ')
sh.sendline('1'); sh.recvuntil('> '); sh.sendline(rand[2])   # 第 2 轮
sh.recvuntil('> ')
sh.sendline('1'); sh.recvuntil('> '); sh.sendline(rand[4])   # 第 3 轮
sh.recvuntil('> ')
sh.sendline('3294967296')                              # 配合解析溢出（见关联卡）
sh.recvuntil('> ')
sh.sendline(str(int(rand[6]) + 1))                     # 最后一次猜数
sh.recvuntil('flag!\n')
print(sh.recv())
```

## 变体与关联

- 时间种子预测：`srand(time(0))` 需本地同秒复算，见 [[ctf-pwn-srand-time-rand-sequence-prediction]]；栈溢出覆写种子为已知值见 [[ctf-pwn-seed-overwrite-rand-sequence-replay]]；`/dev/urandom` 读取失败退化固定序列见 [[crypto-prng-urandom-open-fail-fixed-srand-sequence]]；未调用 `srand` 的固定初始序列见 [[ctf-pwn-unseeded-rand-time-seed-dice-predict-tea-chosen-key]]。
- 同题第二个 bug（十进制解析溢出使余额增加）见 [[ctf-pwn-getlong-check-before-multiply-overflow]]。
- 边界：若种子被截断/异或/只回显部分位，需要修正种子或搜索剩余空间；libc 版本不一致时序列不同（需用目标同版本 libc 或远程探测校准）。

## 检测与防御

- 不要用 `srand/rand` 做安全相关的随机；改用 `getrandom()`/`/dev/urandom` 直接取随机值，绝不把种子或可反推种子的信息输出给用户。
- 若必须用 `rand()`：每个进程用不可预测的 32 位种子且不泄露；对猜数类校验设置失败上限与限速。
- 检测：程序出现 `srand(seed); return seed;` 或回显值等于种子、`rand()%N` 连续命中率异常高。
