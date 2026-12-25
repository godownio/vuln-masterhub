---
id: crypto-prng-glibc-rand-type0-lcg-single-output-prediction
title: initstate 小缓冲使 glibc rand() 退化为 TYPE_0 LCG：单次输出即可递推预测后续
type: scenario
domain: crypto
path: crypto/prng
technique: glibc-rand-type0-lcg-prediction
tags:
- prng
- glibc
- rand
- lcg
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
  verified_at: '2026-12-12T20:41:38+08:00'
  notes: 已对照原文源码与PoC回显核对：TYPE_0退化条件8到31字节、单输出LCG递推、srand0同1均与源码一致
url: /docs/crypto/prng/crypto-prng-glibc-rand-type0-lcg-single-output-prediction/
draft: false
kb_aliases:
- glibc rand TYPE_0
- initstate 8 字节缓冲区
- 1103515245 LCG 预测
- 单输出预测 rand
- srand(0) 与 srand(1) 相同
---

## 一句话结论

当程序用 `initstate(seed, buf, n)` 给 glibc `rand()` 传入 8≤n<32 字节的状态缓冲区时，生成器会退化为 TYPE_0 的经典线性同余式 `x = (x*1103515245 + 12345) & 0x7fffffff`，输出即完整状态；攻击者拿到任意一次输出后即可逐值递推，精确预测后续所有校验值。

## 原理

- `initstate_r` 按缓冲区字节数选择 rand_type：n<8 直接失败；8≤n<32 → TYPE_0；32≤n<64 → TYPE_1；64≤n<128 → TYPE_2；128≤n<256 → TYPE_3；≥256 → TYPE_4。不少程序把“随机数状态”当成小对象，随手传入 8/16 字节缓冲区，就会静默落入 TYPE_0。
- TYPE_0 下 `__srandom_r` 只做 `state[0]=seed`（seed 为 0 时替换为 1，因此 `srand(0)` 与 `srand(1)` 产生完全相同的序列），不构造 31 字反馈数组。
- TYPE_0 下 `__random_r` 执行 `val = (state[0]*1103515245U + 12345U) & 0x7fffffff; state[0]=val; return val;`：输出就是更新后的完整 31 位状态，没有默认 TYPE_3 的 `>>1` 截断。
- 因此“一个输出 = 全部内部状态”：下一个输出由上一个输出唯一确定，误差为零。这与默认 TYPE_3 需要 ≥31 个连续输出、且每步有最低位丢失（base/base+1 两候选）形成鲜明对比。
- 若程序只回显截断值（如 `%100` 后的两位数字），攻击者可在 100 个候选状态中枚举，通常仍然可行；泄漏越完整，成本越低。
- 攻击效果取决于业务对 `rand()` 的信任：猜数游戏、验证码、口令、抽奖、令牌等由该序列派生时，全部可预测。

## 触发条件

- 目标为 Linux/glibc 程序，使用 `initstate`/`initstate_r` 且状态缓冲区为 8–31 字节（或通过 `setstate` 恢复 TYPE_0 状态）。
- 攻击者能获得至少一次完整（31 位）`rand()` 输出，或截断程度可枚举。
- 后续校验/令牌由同一生成器的连续输出派生，且攻击者可以按协议反复提交。
- 生成器在观察点与利用点之间不被重新播种（同一进程、同一 state）。

## 利用步骤

1. 逆向/调试：定位 `initstate` 调用并读取缓冲区大小 n（8–31 即命中）；或用 gdb 查看 `random_data.rand_type == 0`。
2. 找到一次完整输出：如“你是第 N 位访客”、未被取模的首次抽奖结果等；`%d` 打印的非负值就是完整状态。
3. 本地用该实例的 LCG 递推：`x = (1103515245*x + 12345) & 0x7fffffff`，再按业务取模（如 `%100`）生成每个预测值。
4. 按协议连续提交后续预测值完成绕过；若首个观察值与业务校验值之间还消耗过随机数，按消耗次数先空推几步。

## PoC

```python
x = 1841455423            # 观察到的任意一次完整 rand() 输出
def next_rand():
    global x
    x = (1103515245 * x + 12345) & 0x7fffffff
    return x

# 程序以 rand() % 100 作校验时：
# guess = next_rand() % 100
```

## 变体与关联

- **默认 rand()**：不经 `initstate` 时 glibc 使用 TYPE_3（31/3 加法反馈），需 ≥31 个连续输出递推，见 [[crypto-prng-glibc-rand-output-sequence-prediction]]。
- **状态整体泄漏**：若越界读等原语能拿到 31 个状态字，则按 [[crypto-prng-glibc-rand-state-array-leak-prediction]] 精确预测，不受 >>1 影响。
- **LCG 参数未知的通用恢复**：见 [[crypto-prng-lcg-parameter-recovery-delta-gcd]]；本卡的优势是 glibc 参数已知、只需 1 个输出。
- **TYPE_1**：n 为 32–63 字节时进入 7/3 移位反馈，需要 7 个状态字才能恢复。
- **边界**：若每次请求都重新 `initstate` 且种子来自 CSPRNG，则序列不可预测；若输出被强哈希后才展示，则无从递推。

## 检测与防御

- **修复**：不要用 `rand()` 生成任何安全敏感值；改用 `getrandom(2)`、`/dev/urandom`、`RAND_bytes`。
- **代码规范**：禁止把 `initstate` 缓冲区开成小于 128 字节（小缓冲会静默降级算法强度）；对 `rand()` 的使用做静态检查替换。
- **防御**：校验逻辑加速率限制与一次性服务端状态（服务端保存答案而非实时 `rand()` 比较），使预测即使发生也无法批量复用。
- **检测**：同一客户端连续提交与 PRNG 序列高度吻合的“随机”答案、通过率异常；结合内存错误告警发现泄漏原语。
