---
id: binary-pwn-stack-controlled-offset-history-write-pointer-lowbyte-leak-redirect
title: 可控偏移的历史写入覆写结构体内指针低字节：printf 回显泄露 PIE 基址，并把退出路径改指含栈溢出的函数
type: scenario
domain: binary
path: binary/pwn/stack
technique: controlled-write-offset-struct-pointer-lowbyte-leak-redirect
tags:
- pwn
- struct-overflow
- partial-overwrite
- pointer
- pie-leak
- printf
- offset-control
- linux
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1124
  verified_at: '2026-12-13T06:20:09+08:00'
  notes: 已对照原文与图03-05核对：struct calc 含 char num[288]，图04 telescope 标注偏移0x60值可控且可写入位置可溢出到指向返回值的指针，正文与 exp 用 show 的 printf 输出带出地址 base=leak-0x4c60，并把指针改指含栈溢出函数走异常展开。指针字段确切语义原文有限，卡内已标注 medium 与边界，可保留。无比赛名，未设版本。
url: /docs/binary/pwn/stack/binary-pwn-stack-controlled-offset-history-write-pointer-lowbyte-leak-redirect/
draft: false
kb_aliases:
- 可控写入偏移
- 历史记录缓冲溢出指针
- 一字节指针部分覆写
- printf 回显泄露 PIE
- 指针低字节重定向
- 游戏轮次控制写偏移
---

## 一句话结论

当程序把每轮用户输入逐字节追加进结构体内的历史缓冲区（`char num[288]`），且写入偏移由可预测的游戏轮次/随机序列决定时，攻击者可以把写入恰好推进到缓冲区之后的指针字段（原文偏移 0x60），用一个受控字节覆写该指针的最低字节：一方面让 show 功能用 printf 打印历史时连带把指针指向的内存取作字符串输出，借机泄露代码地址（PIE 基址 = 泄露值 - 固定偏移）；另一方面把“退出时取用的返回值指针”改指到含栈溢出的函数，让退出路径把控制流送进该函数的 `read` 溢出点，衔接后续利用。

## 原理

- **结构体布局**：`struct calc { char *unknown; int rounds; char num[288]; char s; }`，历史缓冲区 `num` 之后（同一个结构体内/相邻栈槽）存在指针字段。每轮游戏把用户输入的字符依次写入历史，写入位置/长度由轮次推进，轮次又由 `rand() % 4 + 1` 的序列决定。
- **偏移可控**：先本地用目标同版本 libc 复算 `srand(time(0))` 的随机序列（种子只有秒级时间，序列完全可预测），再按序列选择每轮的运算/输入，就能让累计写入偏移精确停在目标字段之前；原文的做法是打到 0x60 这个偏移。
- **一字节部分覆写**：PIE 程序里同一页内各地址的高字节相同，只改指针最低字节即可把指针在 256 字节范围内重定向，其余高位保持合法。该指针后续被 show 或退出路径使用，攻击者写入的字节（如 0x60）就是新的最低字节。
- **printf 泄露**：show 功能用 printf 输出历史字符串；指针被改指到栈上含代码地址的槽位后，printf 把该槽位起的内容当 C 字符串一直打印到 NUL，代码地址随历史一起输出。读回 6 字节（`\x7f` 结尾）即得 `base + 0x4c60` 形式的地址，减去固定偏移得到 PIE 基址。
- **改指溢出函数**：同一指针（原文称“指向返回值的指针”，退出路径会取用其指向的值）被改成指向存放“含栈溢出函数”地址的栈槽后，退出/返回路径把该地址当作返回值/目标使用，控制流进入那个带 `read(0, buf, 0x30)` 溢出的函数——该函数读满后会 `throw std::runtime_error`，衔接异常展开利用（见关联卡）。
- **为什么成立**：写入偏移没有做上界检查（轮次/长度只按游戏逻辑递增），历史缓冲区与指针字段在内存上连续；PIE 只随机化基址而不随机化页内偏移，一字节覆写足以在已知布局内改向；show 的 printf 把指针指向的内容当作字符串外泄，是典型的信息泄露放大器。
- **边界（原文细节有限）**：指针字段的确切语义（“指向返回值的指针”/退出时取用）与偏移 0x60 的具体落点为该题布局，移植时需按目标结构体重新定位；若写入有严格上界、指针字段不与缓冲区相邻、show 不做字符串输出或地址含 NUL 较早截断，本手法不成立；泄露值需结合实际打印内容判断，避免把历史字符误当地址。

## 触发条件

- 程序把用户输入逐字符/逐轮写入结构体内定长历史缓冲区，写入偏移可随轮次/长度推进且没有上界检查，缓冲区后紧邻指针字段（函数指针、数据指针或退出路径使用的返回地址指针）。
- 写入偏移可被攻击者预先确定：轮次由可预测的伪随机序列（如 `srand(time(0))` + `rand()`）或确定性计数驱动；可本地同 libc 复算。
- 存在一个把该指针指向内容当字符串输出的功能（printf/puts 打印历史、回显等），且被指向的内存中存在可泄露的代码地址。
- 目标为 PIE 时，一字节部分覆写要求目标地址与原指针落在同一 256 字节段内（同一页内通常满足）；非 PIE 可直接改更多字节。

## 利用步骤

1. 逆向结构体与游戏逻辑：确认历史缓冲区大小、写入偏移如何随轮次推进、缓冲区后指针字段的偏移（原文 0x60）与指针用途（show 打印、退出返回值）。
2. 用目标同版本 libc 本地复算 `srand(time(0))` 的随机序列，规划每轮输入，使累计写入偏移逐步推进到指针字段并写入期望字节。
3. 泄露：把指针最低字节改成指向栈上含代码地址的槽位，选择 show，从 printf 输出中取地址，计算 PIE 基址（原文减 0x4c60）。
4. 改向：再调整偏移/输入把指针最低字节改成指向保存“含栈溢出函数”地址的栈槽，使退出路径把控制流带进该函数。
5. 进入溢出函数后按目标发送超长输入（原文 read 上限 0x30、阈值 8），触发 `throw` 并衔接异常展开劫持（见关联卡）完成 getshell。

## PoC

无完整最小 PoC（偏移、指针字段与序列均绑定原题布局）。核心步骤示意：

```python
from pwn import *
p = process('./pwn')
leak_off = 0x4c60  # 泄露地址 - PIE 基址 的固定偏移，按目标确定

# 1) 本地同版本 libc 复算 rand()%4+1 序列，按序列操作把历史写入推进到指针字段
#    （原文在累计值到 0x60 时停手，继续按序列写入其余输入）
# 2) 让一字节写入覆写指针最低字节，然后选 show
p.sendlineafter(b'choice ', b'2')
p.recvuntil(b'History is : ')
leak = u64(p.recvuntil(b'\x7f')[-6:].ljust(8, b'\x00'))   # printf 带出的代码地址
base = leak - leak_off
# 3) 指针已改指含栈溢出的函数，选退出项进入溢出函数
p.sendlineafter(b'choice ', b'4')
p.sendlineafter(b'favorite number', b'\x00'*0x20 + p64(base+0x5080) + p64(base+0x251a))
p.interactive()
```

## 变体与关联

- 与 [[binary-pwn-stack-adjacent-function-pointer-overwrite-ret2win]] 的区别：那张卡是 `gets` 顺序溢出改写栈上相邻函数指针；本卡是“写入偏移可精确推进”的历史缓冲区越界，一字节部分覆写指针低字节，且同一指针先用于信息泄露、再用于改向。
- 与 [[binary-pwn-stack-pie-partial-overwrite-low2-bytes-1-in-16-brute]] 同属 PIE 下部分覆写改向，但那类卡改的是返回地址并依赖概率命中，本卡改的是结构体内指针且偏移可确定。
- 随机序列预测的具体方法见 [[ctf-pwn-srand-time-rand-sequence-prediction]]（同一原子：时间种子 + 同 libc 复算）。
- 改向进入的栈溢出函数后用异常展开把控制流带入无关函数的 catch 后门，见 [[binary-pwn-stack-cpp-exception-borrowed-catch-handler-landing-pad]]。
- 边界：写入上界严格、指针不与缓冲区相邻、show 不做字符串输出、泄露地址被 NUL 提前截断时失效；结构体在只读段或指针被 CFI 校验时不成立。

## 检测与防御

- **代码侧**：历史记录等追加写入必须同时校验“偏移+长度 < 缓冲区容量”，不能让轮次/长度直接充当写入下标；指针字段与可写缓冲区保持足够间距或放入独立只读结构。
- **信息泄露**：show 类功能打印历史时使用 `printf("%.*s", len, buf)` 或带长度上限的输出，不要把指针指向的内容无界当字符串打印；避免在结构性输出中回显未经处理的内存。
- **随机性**：轮次/偏移不要依赖可预测的 `rand()` 序列；安全相关逻辑使用 CSPRNG，且不要用随机数决定内存写入位置。
- **检测特征**：同一会话里“正常历史长度尚未达到却切换到 show”且 printf 输出中出现疑似代码地址的字节；结构体指针字段最低字节恰为可控输入值；随后进程进入异常路径并在 landing pad 处执行 system。
