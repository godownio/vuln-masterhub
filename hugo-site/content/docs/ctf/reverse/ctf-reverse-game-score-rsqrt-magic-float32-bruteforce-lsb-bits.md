---
id: ctf-reverse-game-score-rsqrt-magic-float32-bruteforce-lsb-bits
title: 小游戏分数校验逆向：0x5F3759DF 快速平方根倒数 float 公式复刻枚举 win_count，按 score 二进制位（LSB 先行）拼出 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: game-score-rsqrt-magic-float32-bruteforce-lsb-binary-bits
tags:
- ctf
- reverse
- game
- float
- magic-constant
- rsqrt
- brute-force
- binary-bits
- ida
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-15'
verification:
  verified_by: V1281
  verified_at: '2026-12-15T01:45:07+08:00'
  notes: 已对照原文核对：前 4 字符 XOR 还原（ida_chars=[0x16,0xE4,0xB3,0xBD]、v11=0xA991E504 小端字节）、0x5F3759DF 快速平方根倒数 float32 复刻枚举 win_count、score=0x20002 LSB-first 位串还原 flag 均与原文脚本一致。dedup 复核 only self-duplicate，top related（embedded-game-validator-pipe-snake、predictable-score-derived-aes-key-iv，cos 0.886/0.885）为不同手法非同链。
url: /docs/ctf/reverse/ctf-reverse-game-score-rsqrt-magic-float32-bruteforce-lsb-bits/
draft: false
kb_aliases:
- '0x5F3759DF'
- 快速平方根倒数
- 游戏分数校验
- win_count 枚举
- score 二进制位
- LSB 先行二进制串
- 浮点魔数逆向
- v12%2+48
---

## 一句话结论

遇到“玩游戏刷分才能过”的校验题可跳过游戏直接逆校验函数：前 4 个字符由 32 位常量 0xA991E504 的 4 个字节与目标数组逐字节异或再 +0x30 恢复（得 "B1RD"）；后半段 flag 是 score 的二进制位（`v12 % 2 + 48` 后 `v12 /= 2`，即 LSB 先行）与目标位串逐一比对；score 由 win_count 经 `0x5F3759DF - (bits(float(win_count)) >> 1)` 快速平方根倒数初值 + 一次牛顿迭代的 float32 公式算出，用同精度（float32）复刻公式枚举 win_count 使结果命中比较常量 0x436AE，即得 score=0x20002，还原完整 flag。

## 原理

- **游戏部分只是门面**：真正判定在“校验函数”里——它只拿 4 个字符与 score 做比较，不依赖游戏是否真的在玩；IDA 直接看校验即可。
- **32 位字按 8 位右移 = 逐字节异或**：`v19 += 8` 每轮，`(v11 >> v19) ^ (Dst[i] - '0')` 就是取 v11（0xA991E504 → 小端字节 04 E5 91 A9）的第 i 个字节去异或输入的数字字符值；条件 `target[i] == (v11 >> 8i) ^ (Dst[i] - '0')`，所以 `字符 = (target[i] ^ v11_byte[i]) + 0x30`。target 数组（原文 `ida_chars = [0x16,0xE4,0xB3,0xBD]`）异或后得 'B','1','R','D'。
- **score 的位串比较**：`if (v17 != v12 % 2 + 48) break; v12 /= 2; if (!v12) goto LABEL_20;` 逐次取 v12 的最低位与目标字符串逐字符比对，所以期望字符串是整数的 LSB-first 二进制表示（长度等于 `bit_length`），必须按从低位到高位的顺序还原，别倒过来读。
- **0x5F3759DF 快速平方根倒数**：`inv_bits = 0x5F3759DF - (bits((float)x) >> 1)` 是 Quake III 式快速 1/sqrt(x) 的整数初值；随后 `(1.5 - (inv * (x*0.5)) * inv) * inv` 是一次牛顿迭代（`x*0.5` 在代码里以 `float t=(float)win_count*0.5` 的位模式 `bvisible` 传入）。结果再 `*1e8`、`*10 + 5`、`/10` 并取整，与常量 0x436AE 比较。
- **必须用 float32 逐步舍入**：公式全是单精度 float 运算，复刻时每一步都要按 float32 舍入（C 里 `float` 变量 / `*(float*)&bits`），用 float64 算会得到不同的 `res`、枚举失败；`dwCursorPosition` 与 `bvisible` 通过 `int` bit-cast 取位模式，复刻时用 union/`memcpy` 等价操作。
- **可枚举性**：win_count 从 1 递增枚举，每次只是几条浮点指令，很快命中 0x20002（0x20002 的 LSB-first 18 位二进制即 "010000000000000001"），原文最终 flag 为 `flag{B1RD010000000000000001}`。

## 触发条件

- 逆向题存在游戏/得分逻辑，且通关校验用“得分值”参与计算或比较（而非真实游戏状态）。
- 得分由确定的整数/浮点公式从计数器（如 win_count）派生，比较对象是常量或位串。
- 得分以二进制位（`%2` / `/=2`）的形式与目标串比较。
- 期望的中间常量（本例 0x436AE）可从反编译/调试读出。

## 利用步骤

1. 跳过游戏交互，直接定位校验函数；IDA 反编译看到逐字节 XOR 的比较与 score 按位比较两段。
2. 前 4 位：按 `(target[i] ^ v11_byte[i]) + 0x30` 解出 "B1RD"（v11 = 0xA991E504 按小端拆字节）。
3. 找 score 的比较常量（0x436AE）与 score 的 float 生成公式（识别 0x5F3759DF 魔数）；用 float32 复刻公式，枚举 win_count 命中常量 → win_count=0x20002。
4. 把 score 写成 LSB-first 二进制串：`''.join(str((score >> i) & 1) for i in range(score.bit_length()))`，拼到 "flag{" + "B1RD" 之后。
5. 用程序验证完整 flag。

## PoC

前 4 字符还原（原文脚本）：

```python
ida_chars = [0x16, 0xE4, 0xB3, 0xBD]
v11 = [0x04, 0xE5, 0x91, 0xA9]   # 0xA991E504 小端拆字节
flag = ""
for i in range(len(ida_chars)):
    flag += chr((ida_chars[i] ^ v11[i]) + 0x30)
print(flag)   # B1RD
```

win_count 枚举（原文 C 脚本，float 运算需保持单精度）：

```c
#include <stdio.h>
int main() {
    for (int win_count = 1; win_count != 0xffffffff; win_count++) {
        float t = ((float)win_count) * 0.5f;
        int bvisible = *(int*)&t;                       // bits(float(win_count*0.5))
        t = (float)win_count;
        int dwCursorPosition = 0x5F3759DF - ((*(int*)&t) >> 1);   // fast inverse sqrt 初值
        int res = (int)( ((((((1.5f - ((*(float*)&dwCursorPosition) * (*(float*)&bvisible))
                    * (*(float*)&dwCursorPosition)) * (*(float*)&dwCursorPosition)))
                    * 100000000.0f) * 10.0f) + 5.0f) / 10.0f );
        if (res == 0x436AE) { printf("find! win_count = %d\n", win_count); break; }  // 0x20002
    }
    return 0;
}
```

最低位先行还原二进制串：

```python
score = 0x20002
bits = ''.join(str((score >> i) & 1) for i in range(score.bit_length()))
print("flag{B1RD" + bits + "}")   # flag{B1RD010000000000000001}
```

## 变体与关联

- 变体：同类“分数门控”题可直接读目标位串（`&v37` 指向的数组）而不枚举 win_count；若程序把 win_count 做了链式状态变换，则需按公式逆推或 z3。
- 关联：[[ctf-reverse-per-char-transform-lookup-table-brute]]（逐字符校验爆破）、[[ctf-reverse-hidden-runtime-table-aes-sha256-bytewise-bruteforce]]、[[ctf-reverse-llvm-obfuscated-per-char-cubic-equation-bruteforce]]（同为“识别逐位校验 + 枚举”）。
- 边界：复刻 float 时用错精度（float64）或漏掉 bit-cast 会枚举不出常量；位串若按 MSB-first 读会得到倒序错误字符串。

## 检测与防御

- 出题视角：不要只校验可离线枚举的 score 数值/位串；应把 flag 校验与真实游戏状态绑定，或对计数器做不可逆/带全局状态的变换；避免使用经典魔数常量 0x5F3759DF 的公式直接暴露校验逻辑。
- 逆向视角：看到 0x5F3759DF 立刻想到快速平方根倒数，按 float32 逐步复刻；对整数计数器直接枚举即可。
