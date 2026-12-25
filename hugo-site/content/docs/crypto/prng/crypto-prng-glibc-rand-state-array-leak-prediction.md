---
id: crypto-prng-glibc-rand-state-array-leak-prediction
title: glibc rand() 状态数组泄漏：31 个状态字精确恢复 TYPE_3 并预测后续输出
type: scenario
domain: crypto
path: crypto/prng
technique: glibc-rand-state-array-leak-prediction
tags:
- prng
- glibc
- rand
- state-recovery
- memory-disclosure
- initstate
- prediction
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1089
  verified_at: '2026-12-12T20:41:35+08:00'
  notes: 已对照原文源码与3个PoC回显核对：fptr/rptr回拨与调用31次递推一致，无比赛名无来源泄漏字段，未标affected_versions符合原文
url: /docs/crypto/prng/crypto-prng-glibc-rand-state-array-leak-prediction/
draft: false
kb_aliases:
- glibc random_data 状态泄漏
- initstate 状态区越界读
- rand 状态数组恢复
- TYPE_3 精确预测
- 31 个状态字
---

## 一句话结论

当程序通过 `initstate(seed, buf, 128)` 使用 glibc `rand()` 的 TYPE_3 生成器，而某个越界读等内存泄漏原语能把状态缓冲区（31 个 32 位状态字）读出并回显时，攻击者可按 `state[fptr] += state[rptr]` 的加法反馈规则在本地完整复刻生成器，精确预测泄漏之后的每一个 `rand()` 输出，不必像“只拿到输出”那样面对最低位丢失带来的候选枚举。

## 原理

- glibc 的 `rand()` 内部走 `__random_r`。默认（也是 `initstate` 缓冲区 ≥128 字节且 <256 字节时）使用 TYPE_3：degree=31、separation=3，即 31 个 32 位状态字（124 字节）组成环形状态数组；紧邻数组前的 1 个 32 位字存放“类型 + 当前 rptr 偏移”的元数据。
- 每次调用：`val = state[fptr] += state[rptr]`（32 位模加），对外返回 `val >> 1`；随后 fptr、rptr 各前进一格（模 31 回绕），且 fptr 始终领先 rptr 3 格。
- 关键差异：外部输出被右移 1 位，最低位丢失；而状态字本身没有丢位。只要泄漏了全部 31 个状态字，并知道当前 fptr/rptr 的位置，递推结果唯一且精确。
- 指针位置由调用历史决定：`initstate` 内部会丢弃 10×degree=310 次输出（310 是 31 的整数倍，指针回到起点），结束后 fptr=&state[3]、rptr=&state[0]。之后每调用一次 `rand()` 两者各前进一格。若泄漏发生时程序已调用过 N 次 `rand()`，则 fptr=state[(3+N) mod 31]、rptr=state[N mod 31]。
- 为什么容易泄漏：状态缓冲区常被程序放在栈上的小数组里（如 `char arg[128]`、`int arg[32]`），与用户可控索引的业务数组相邻；业务数组下标未做上界校验时，`gift[33+i]` 之类的越界读取就会落到状态区，把原始状态字以十进制整数直接回显给攻击者。
- 典型布局：`int gift[32]; int arg[32];` 经 `initstate(seed, (char *)arg, 128)` 后状态为 arg[1..31]；程序先调用 32 次 `rand()` 填满 gift（指针前进 32 格：fptr=state[4]、rptr=state[1]），随后允许按任意下标读 gift，`gift[33+i]` 即越界读到 state[0..30]。攻击者读 31 个值得到全状态，用 fptr=4/rptr=1 复刻即可精确生成之后的全部输出（注意 32 位补码：负数回显需还原为无符号）。
- 若泄漏前调用次数未知，可利用“fptr 领先 rptr 3 格”的不变量枚举 31 种 rptr 位置，用任意一个已知后续输出（考虑 >>1 的 base/base+1 两候选）校准出真实位置。

## 触发条件

- 目标在 Linux/glibc 下使用 `rand()`（默认 TYPE_3，或 `initstate`/`setstate` 使用 128–255 字节状态区）。
- 存在能读出状态缓冲区的信息泄漏原语：越界数组读、未初始化内存回显、`%s` 越界、堆溢出数据回显、内存 dump 等；泄漏需覆盖 31 个连续状态字且顺序确定。
- 泄漏之后生成器不被 `setstate`/重新播种打断（同一进程继续使用同一状态）。
- 后续安全敏感判定（口令、验证码、游戏胜负、令牌）由该 `rand()` 序列派生。
- 攻击者能按协议提交预测值；若输出还被 `%` 取模截断，只需在候选集合内枚举。

## 利用步骤

1. 逆向/调试确认：`initstate` 的缓冲区大小（128–255 字节 → TYPE_3）、状态缓冲区相对业务数组的布局、越界读的下标偏移，以及泄漏前 `rand()` 的累计调用次数（也可用 gdb 直接查看 `random_data` 的 rand_type/rand_deg/rand_sep/fptr/rptr）。
2. 通过越界读等原语读出 31 个状态字（有符十进制回显按 32 位补码还原为无符号）。
3. 计算指针位置：N 次调用后 fptr=(3+N)%31、rptr=N%31；N 未知时枚举 31 种 rptr 位置并用一个已知输出校准。
4. 本地复刻生成器（见 PoC），按业务代码相同的取模（如 `% 100`）算出后续每个校验值。
5. 按交互协议连续提交预测值完成绕过；若预测值与实际不符，检查布局偏移、调用次数与是否有其他代码消耗了随机数。

## PoC

```python
M = 31
state = leaked_state_words[:31]   # 越界读泄漏的 31 个 32 位状态字（顺序 = state[0..30]）
f, r = 4, 1                       # 泄漏前已调用 32 次 rand(): f=(3+32)%31, r=32%31

def rand():
    global f, r, state
    state[f] = (state[f] + state[r]) & 0xffffffff
    out = state[f] >> 1
    f = (f + 1) % M
    r = (r + 1) % M
    return out

# 调用次数未知时：对 pos in range(31) 令 r=pos, f=(pos+3)%31，
# 先试算一次并与任意一个已知真实输出（base 或 base+1）比对，校准后再连续预测。
```

## 变体与关联

- **只拿到输出、拿不到状态**：用 [[crypto-prng-glibc-rand-output-sequence-prediction]] 的 31/3 递推（`outputs[-31]+outputs[-3]` 加 base/base+1 两候选）；本卡是原始状态字泄漏，无最低位损失。
- **TYPE_4（状态区 ≥256 字节）**：degree=63、sep=1，需要 63 个状态字，递推结构相同。
- **TYPE_1/TYPE_2**：degree 分别为 7/15，sep 分别为 3/1，按同一结构复刻。
- **小缓冲退化**：`initstate` 只给 8–31 字节时进入 TYPE_0（LCG），见 [[crypto-prng-glibc-rand-type0-lcg-single-output-prediction]]。
- **状态不可泄但种子小**：见 [[crypto-prng-glibc-rand-small-seed-bruteforce]]。

## 检测与防御

- **修复**：安全敏感随机值一律改用 CSPRNG（`getrandom(2)`、`/dev/urandom`、`RAND_bytes`），不要用 `rand()` 派发口令、验证码、令牌或胜负判定。
- **消除泄漏**：对所有数组下标做上界校验；状态缓冲区不要与用户可索引的数据结构放在同一可读区域；编译启用 `_FORTIFY_SOURCE`、栈保护与 ASan。
- **降低影响**：关键值不要长期依赖同一个 PRNG 状态；根本修复是每个敏感值都由 CSPRNG 生成。
- **检测**：内存错误/越界读告警；单个会话连续读取远超业务所需长度的数据；同一客户端在大量“随机”挑战中全部命中。
