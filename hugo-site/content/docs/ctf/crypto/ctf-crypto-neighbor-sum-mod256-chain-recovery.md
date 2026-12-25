---
id: ctf-crypto-neighbor-sum-mod256-chain-recovery
title: 相邻三字节求和 mod 256 自定义编码的链式还原：已知前缀给两个种子，逐字符由密文唯一推出下一明文
type: scenario
domain: ctf
path: ctf/crypto
technique: neighbor-sum-mod256-recurrence-chain-recovery
tags:
- ctf
- crypto
- custom-encoding
- recurrence
- brute-force
- mod256
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1047
  verified_at: '2026-12-10T17:18:35+08:00'
  notes: 已对照原文circular_maze题核对（本篇无图片）：enc为c[i]=(data[i-1]+data[i]+data[(i+1)%len])%256，card的链式消元p[i+1]=(c[i]-p[i-1]-p[i])mod256与已知前缀FM两seed逐位还原逻辑一致；PoC与原文EXP等价（原文用ord循环65..126匹配mess[i]），最终flag flag{...}一致；无source泄漏，CTF题无受影响版本
url: /docs/ctf/crypto/ctf-crypto-neighbor-sum-mod256-chain-recovery/
draft: false
kb_aliases:
- circular_maze
- 邻居相加取模编码
- 三字节递推还原
- 循环加和编码逆推
---

## 一句话结论

当编码满足 `c[i] = (p[i-1] + p[i] + p[i+1]) mod 256`（下标按长度循环）时，每个密文字节只引入一个新的未知明文：已知（或猜出）前两个明文字符后，后续每个字符都由密文唯一确定为 `p[i+1] = (c[i] - p[i-1] - p[i]) mod 256`；结合明文可打印字符范围逐位校验，即可从已知 flag 前缀出发把整串一路还原并验证。

## 原理

- **方程结构可链式消元**：编码把每个明文位同时放进三个相邻密文方程，未知数比方程多 2；一旦固定前两个明文（如已知前缀 `FM`），从 `i=1` 起每个方程恰好剩一个新未知数，解唯一。
- **取模与循环边界**：下标 `(i-1) mod len`、`(i+1) mod len` 使首尾耦合；正向递推到最后时可用已知结尾字符（如 `}`）对闭环做校验，反向同理。
- **字符集过滤**：CTF flag 通常限定可打印 ASCII（如 65..126）；递推时对候选做范围检查，能发现种子/边界错误，也能在种子未知时暴力前两位（256² 或字符集² 种）。
- **为什么这不是"暴力搜索"**：前缀已知时不需要枚举整串，递推是多项式时间；字符集检查只是每步常数级验证。

## 触发条件

- 目标密文由"相邻字节线性组合（加/减/异或）取模"类自定义编码生成，且编码代码或题目说明可见。
- 已知明文的至少两个相邻字符（flag 前缀/格式），或可用字符集暴力出头两个字符。
- 明文限定在可判定字符集内（便于逐步验证）。

## 利用步骤

1. 阅读编码实现，确认每个输出字节依赖哪些明文字节及其系数/取模（本例 `% 256`、邻居为 i-1/i/i+1）。
2. 由已知前缀取两个明文种子 `p0, p1`，令 `i=1`。
3. 对每个候选字符 j（如 65..126），测试 `c[i] == (p[i-1] + p[i] + j) mod 256`，命中的 j 即 `p[i+1]`。
4. 前移状态（`p[i-1], p[i] = p[i], j`，`i += 1`），重复直到解出全部明文；用已知结尾字符验证闭环。
5. 若种子未知：枚举字符集内前两位组合，按同样流程展开并按可打印范围/闭合条件过滤。

## PoC

```python
flag_prefix = "FM"                 # 已知前缀给两个种子
mess = open("./flag.enc", "rb").read()
flag_1, flag_2 = ord(flag_prefix[0]), ord(flag_prefix[1])
out = list(flag_prefix)
i = 1
for _ in range(len(mess) - 2):
    for j in range(65, 127):       # 可打印字符集
        if mess[i] == (flag_1 + flag_2 + j) % 256:
            out.append(chr(j))
            flag_1, flag_2 = flag_2, j
            i += 1
            break
print("".join(out))                # flag{...}
```

## 变体与关联

- 系数变体：`c[i] = (a·p[i-1] + b·p[i] + c·p[i+1]) mod 2^n` 时，只要最高位系数在模意义下可逆，仍可逐位解出；不均可逆时需按方程组解线性系统。
- 窗口变体：依赖 k 个相邻字节时，需要 k-1 个已知明文种子或暴力（字符集^(k-1)）出种子。
- 异或/混合变体：加法换成异或同样可链式推导（`p[i+1] = c[i] ^ p[i-1] ^ p[i]`）。
- 与已知明文结构结合：flag 前缀/后缀、JSON 字段名等固定片段常可直接当种子，见已知明文类 XOR/编码卡。

## 检测与防御

- 该手法为离线求解，防御角度属于编码设计问题：线性/确定性递推无法抵抗已知明文，应改用带密钥的流密码或对每个位置引入密钥化 nonce，避免"已知两个字符即可外推全串"。
- 对 CTF 出题：若想加难度，可隐藏一个起始随机偏移或加入非线性 S 盒，使递推不可直接消元。
