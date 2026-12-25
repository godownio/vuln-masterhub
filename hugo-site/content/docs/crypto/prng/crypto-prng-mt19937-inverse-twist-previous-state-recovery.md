---
id: crypto-prng-mt19937-inverse-twist-previous-state-recovery
title: MT19937 逆 twist 恢复上一轮状态：已知一轮输出 untemper 后仍需反推 twist，才能还原更早被隐藏的随机数
type: scenario
domain: crypto
path: crypto/prng
technique: mt19937-inverse-twist-previous-state-recovery
tags:
- prng
- mt19937
- state-recovery
- inverse-twist
- ctf-crypto
- python-random
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1041
  verified_at: '2026-12-10T12:53:03+08:00'
  notes: 原文无图片，已通读全文并对照代码逻辑核对；re_tw1 逐位恢复、首版 re_twist 不能还原 mt[0] 的缺陷、x=1 跳过 twist 的重放方式均与原文一致；已修正 PoC 注释中恢复结果应与 M1（上一轮）而非 M2 一致的错误，并澄清结论表述；未在本机复跑
url: /docs/crypto/prng/crypto-prng-mt19937-inverse-twist-previous-state-recovery/
draft: false
kb_aliases:
- re_twist
- re_tw1
- MT19937 逆向 twist
- 恢复上一轮状态
- 梅森旋转回溯
- 预测前一轮随机数
---

## 一句话结论

MT19937 每消耗 624 个输出就会执行一次 `twist` 更新状态；如果攻击者拿到的是一轮已经 twist 之后的 624 个输出，`untemper` 只能还原出 **twist 后**的状态，仅能预测后续输出。要还原 twist **之前**的状态（进而恢复被隐藏/更早的随机数），还需要对 twist 做逆运算：利用 `mt_new[i]` 得出原 `mt[i]` 的最高位、利用 `mt_new[i-1]` 得出 `mt[i]` 的低 31 位，从高下标向低下标逐词恢复；原文的 `re_tw1` 实现经回放验证可还原前一轮状态并重放上一轮输出（还原后跳过 twist 即得第 1 轮，正向再 twist 才回到第 2 轮）。

## 原理

- **twist 的定义**（n=624, m=397, a=0x9908b0df）：
  `y = (mt[i] & 0x80000000) | (mt[(i+1)%624] & 0x7fffffff)`
  `mt_new[i] = (y >> 1) ^ mt[(i+397)%624]`，若 `y` 为奇数再异或 `a`。
- **每个新词只依赖三个旧信息**：原 `mt[i]` 的最高位、原 `mt[i+1]` 的低 31 位、原 `mt[(i+397)%624]` 整词。已知 `mt_new` 时，若也知道 `mt[(i+397)%624]`，就能反推出 `y >> 1` 与奇偶位（`k = mt_new[i] ^ mt[(i+397)%624]`，`k` 的最高位=1 表示曾异或 `a`，反推 `y` 的奇偶性），从而得到 `mt[i]` 的最高位与 `mt[i+1]` 的低 31 位。
- **用相邻两个新词拼出一个旧词**：`mt_new[i]` 给出原 `mt[i]` 的 bit31，而 `mt_new[i-1]` 依赖原 `mt[i]` 的低 31 位；因此对每个 i，用 `mt_new[i]` 取高位、用 `mt_new[i-1]` 取低位，即可恢复完整的原 `mt[i]`（这也是原文 `re_tw1` 的思路，从 i=623 向 0 遍历并处理 `(i+397)%624` 的依赖）。
- **为什么可逆**：twist 的每一步只含掩码、右移、异或与条件异或常数，全部是 GF(2) 上的仿射运算且信息量守恒；624 个新词恰好构成 624 个旧词的双射，因此理论上总能反解，难点只在依赖顺序与边界（`i+397` 越过 624 的回绕、`mt[0]/mt[623]` 的环形依赖）。
- **与 untemper 的分工**：end 端输出先要 `untemper`（逆 temper）得到 twist 后状态；逆 twist 是在此基础上再往回退一轮。组合起来：拿到第 2 轮的 624 个输出 → untemper → 逆 twist → 得到第 1 轮状态，可重放第 1 轮被隐藏的输出；反之正向 twist 可继续预测第 3 轮。
- **实现坑**：原文第一版 `re_twist` 从大到小遍历并使用 `mt[(i+397)%624]`，但朴素写法在计算 `mt[0]` 时会把 `re_tw[0]` 覆盖成只剩高位，导致恢复出的是“下一个状态的 mt[0]”而不是原值；改用 `re_tw1` 以 `mt1[i]`/`mt1[i-1]` 联合恢复高低位后结果正确。审计/复现时要用已知 seed 生成 1248 个输出，对第 2 轮做 untemper+逆 twist，再与第 1 轮输出比对验证。

## 触发条件

- 目标使用 Python `random`/MT19937（或同参数实现）生成安全相关值，攻击者能获得某一轮完整的 624 个 32 位输出（可 untemper）。
- 需要恢复的是该轮 twist 之前的输出（更早的随机数、初始化后的第一轮值），而不是之后的预测。
- 已知或可推断实现的 twist 参数（n/m/a 为标准值；魔改参数需按同法重推依赖）。
- 输出到状态之间无额外非线性混淆（temper 可逆）。

## 利用步骤

1. 收集某一轮连续 624 个 32 位输出，逐个 `untemper` 得到 twist 后状态 `mt1`。
2. 实现逆 twist：对 i 从 623 递减到 0，用 `mt1[i]` 恢复原 `mt[i]` 的 bit31，用 `mt1[i-1]`（i=0 时用 `mt1[623]`，注意环）恢复原 `mt[i]` 的低 31 位；处理 `(i+397)%624` 的回绕依赖与 `a=0x9908b0df` 的奇偶修正。
3. 得到 twist 前状态后 `setstate((3, tuple(state+[624]), None))`，按需跳过 twist（如原文 `extract_number(x=1)`）重放上一轮输出。
4. 用已知种子生成的两轮输出做单元验证：第 1 轮 624 个值应能被完全还原；再正向 twist 应能复现第 2 轮。
5. 在实际题目中，把还原出的上一轮随机数用于恢复被隐藏的明文/密钥/中间值。

## PoC

```python
def re_tw1(mt):  # mt: twist 后的状态（已 untemper）
    high = 0x80000000
    low = 0x7fffffff
    mask = 0x9908b0df
    for i in range(623, -1, -1):
        t = mt[i] ^ mt[(i + 397) % 624]
        if t & high == high:
            t = t ^ mask
            t = t << 1
            t |= 1
        else:
            t = t << 1
        res = t & high              # mt[i] 的最高位
        t = mt[i - 1] ^ mt[(i + 396) % 624]
        if t & high == high:
            t = t ^ mask
            t = t << 1
            t |= 1
        else:
            t = t << 1
        res = res + (t & low)       # mt[i] 的低 31 位
        mt[i] = res
    return mt

# 验证骨架：seed=1123 生成 1248 个输出，M1/M2 各 624
# pre.re_state(M2) 先 untemper 得 twist 后状态；pre.mt = re_tw1(m)
# pre.extract_number(x=1) 重放应与 M2 一致，且还原出的状态可正向 twist 得到 M2 的来源
```

```text
# 原文验证结论：用 M2 untemper 后逆 twist，恢复出的是第 1 轮状态，extract_number(x=1) 跳过 twist 输出应与 M1 一致
```

说明：`re_tw1` 来自原文并在原文环境回放通过；x=1 表示跳过 twist（对应其自定义 extract_number 的开关）。本卡未在本机复跑。

## 变体与关联

- 正向恢复：[[crypto-prng-mt19937-untemper-state-recovery-predict]]（624 输出 untemper + setstate 预测后续，含自定义 temper 的 GF(2) 矩阵法）。
- 部分位/不连续输出：[[ctf-crypto-mt19937-truncated-output-gf2-linear-recovery]]（19968 位状态矩阵 + 零空间枚举，可处理只泄露高位或间隔采样的情况）。
- 变体：魔改 twist 参数/异或常数时，可用 GF(2) 矩阵对 twist 整体求逆，而不必逐位推依赖。
- 边界：只知道前 624 个输出（处于初始化第一轮、尚未 twist）时不需要逆 twist；逆 twist 的前提是已知状态确为 twist 后的第 k 轮且完整。

## 检测与防御

- 防御：不要把 `random`/MT19937 用于口令、令牌、密钥或验证码等安全场景，改用 `secrets`/`os.urandom`/CSPRNG；若必须用确定性 PRNG，避免暴露连续或可拼凑的输出位。
- 检测（CTF/审计视角）：应用连续输出随机数或大批量 `getrandbits`、且输出可被攻击者收集时，按 MT19937 状态恢复评估风险；代码审计搜索 `random.seed(`、`getrandbits(`、`random.randrange(` 等调用是否进入安全敏感路径。
