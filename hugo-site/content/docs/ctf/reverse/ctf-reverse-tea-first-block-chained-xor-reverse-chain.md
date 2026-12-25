---
id: ctf-reverse-tea-first-block-chained-xor-reverse-chain
title: 魔改 TEA 只加密首两块 + 后续 DWORD 链式 XOR：从末尾 T^n 反推 T^0 还原 40 字节
type: scenario
domain: ctf
path: ctf/reverse
technique: tea-first-block-chained-xor-tn-chain-decrypt
tags:
- ctf
- reverse
- tea
- modified-crypto
- xor-chain
- block-cipher
- decryption
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1125
  verified_at: '2026-12-13T06:47:46+08:00'
  notes: 已对照原文与12张图片核对；按文中算法与 key 独立重算：魔改 TEA 链式5代加密可逐 DWORD 复现全部密文，标准 TEA（sum 先累加）不匹配，说明卡内 sum 末尾累加描述必要；逆链解出 40 字节明文；已修正标准TEA表述
url: /docs/ctf/reverse/ctf-reverse-tea-first-block-chained-xor-reverse-chain/
draft: false
kb_aliases:
- TEA 链式 XOR
- 只加密前两个 DWORD
- T^n 链式异或
- 后续块 XOR 首块
- 40 字节 TEA 变体
---

## 一句话结论

当自定义校验例程把 40 字节输入拆成 10 个 DWORD，只对最初两个 DWORD 做 TEA 加密，然后把“TEA 结果再反复加密”得到的 `T^2…T^5` 依次写回前两个 DWORD，并用它们 XOR 后续各 DWORD 时，密文的前两个 DWORD 保存的是最后一代 `T^5`；解密从 `T^5` 反复做 TEA 逆变换，逐代解出 `T^4、T^3、T^2、T^1、T^0`，同时用每代的值 XOR 对应后续块，最终按 `P0||P1||…||P4` 顺序拼回 40 字节明文。

## 原理

- **输入布局**：输入 40 字节 = 10 个小端 DWORD，记为 `W0..W9`。程序取 `(v0,v1)=(W0,W1)` 作为 TEA 的 64 位块。
- **只加密首块**：`TEA(v0,v1)` 做 16 轮 TEA 轮函数（delta 为 `0x9E3779B9`，代码里写成 `sum -= 0x61C88647`，且 `sum` 在每轮末尾才累加，首轮用 `sum=0`），得到 `T^1` 并写回 `W0,W1`。
- **链式代际**：随后对 `i = 2,4,6,8` 循环：
  1. 对当前 `(v0,v1)` 再做一次 TEA，得到 `T^2、T^3、T^4、T^5`；
  2. 把新值写回 `W0,W1`；
  3. 用新值 XOR `W[i], W[i+1]`。
- **最终密文结构**（设明文块 `P0=(原始 W0,W1)`、`P1=(W2,W3)`…）：
  - `W0,W1 = T^5`；
  - `W8,W9 = P4 XOR T^5`；
  - `W6,W7 = P3 XOR T^4`；
  - `W4,W5 = P2 XOR T^3`；
  - `W2,W3 = P1 XOR T^2`。
  其中 `P0` 没有以任何 XOR 形式直接存储，而是等于 `T^0 = TEA^{-1}(T^1)`（因为 `T^1 = TEA(P0)`）。
- **为什么可逆**：TEA 对固定 key 是双射；各代 `T^n` 都能由 `T^5` 连续做逆变换得到。逆序过程：
  `T^5 = (W0,W1)` → 解 `P4 = (W8,W9) XOR T^5` → `T^4 = TEA^{-1}(T^5)` → 解 `P3 = (W6,W7) XOR T^4` → … → `T^1` → `T^0 = P0`。
- **块顺序容易搞反**：密码流中靠后的 `W` 对应逻辑上靠后的明文块（`W8,W9→P4`），而 `W0,W1` 是链尾；按 `P0,P1,P2,P3,P4` 顺序拼接才能得到正序明文。

## 触发条件

- 逆向目标中出现 16 轮 TEA 结构（`0x9E3779B9` / `0x61C88647`、`(key[1]+(next>>5)) ^ (sum+next) ^ (key[0]+16*next)`），但输入长度大于 8 字节且只有前两个 DWORD 被加密。
- 后续 DWORD 以 `W[i] ^= W[0]; W[i+1] ^= W[1]` 的形式处理，且每轮前 `W0,W1` 被更新为新的 TEA 输出。
- 已知 key、密文，输入长度是 8 字节的整数倍（本例 40 字节）。

## 利用步骤

1. 在反编译代码中确认 TEA 加密函数与 key；确认主循环中 `W0,W1` 每轮被新 TEA 输出覆盖，后续块与之 XOR。
2. 把密文按小端切成 10 个 DWORD；令 `(v0,v1)=(W0,W1)`，此时它是 `T^5`。
3. 循环：用 `T^5` 解当前最高一组的 XOR 块（`W8,W9 = P4 XOR T^5`），然后对 `(v0,v1)` 做一次 TEA 逆变换得到下一代，继续解 `W6,W7`、`W4,W5`、`W2,W3`。
4. 再逆变换两次得到 `T^1、T^0`，`T^0` 就是第一块明文 `P0`。
5. 按 `P0||P1||P2||P3||P4` 的顺序拼接并转 ASCII；若输出逆序，检查块索引映射是否读反。

## PoC

```python
from struct import pack

def tea_dec(v0, v1, key):
    s = (-0x61C88647 * 16) & 0xffffffff
    for _ in range(16):
        s = (s + 0x61C88647) & 0xffffffff
        v1 = (v1 - ((key[3] + (v0 >> 5)) ^ (s + v0) ^ (key[2] + ((16 * v0) & 0xffffffff)))) & 0xffffffff
        v0 = (v0 - ((key[1] + (v1 >> 5)) ^ (s + v1) ^ (key[0] + ((16 * v1) & 0xffffffff)))) & 0xffffffff
    return v0, v1

def decrypt(W, key):
    v0, v1 = W[0], W[1]              # T^5
    out = [None] * 5
    out[4] = pack('<I', W[8] ^ v0) + pack('<I', W[9] ^ v1)
    for k in (3, 2, 1):
        v0, v1 = tea_dec(v0, v1, key)          # T^(k+1) -> T^k
        out[k] = pack('<I', W[2 * k] ^ v0) + pack('<I', W[2 * k + 1] ^ v1)
    for _ in range(2):
        v0, v1 = tea_dec(v0, v1, key)          # T^1 -> T^0
    out[0] = pack('<I', v0) + pack('<I', v1)
    return b''.join(out)
```

说明：`W` 为 10 个小端 DWORD 密文；若有额外轮次或不同代际数量，按“从最后一代反推、每代解一组 XOR 块”的同一结构扩展。

## 变体与关联

- **其它魔改 TEA**：轮函数加掩码/额外 XOR、轮数变化、只加密指定块，见 [[ctf-reverse-cpp-vtable-modified-tea-mask-xor]]、[[ctf-reverse-apk-java-modified-xtea-round-counter-xor-decrypt]]、[[ctf-reverse-divzero-seh-tea-rand-sum-key-patch]]。
- **链式异或的其它形态**：如果程序把 `W0,W1` 保留为初始 `T^1` 而另存链尾，解密顺序需相应调整；如果 XOR 使用上一块的密文而非 TEA 输出，则退化为 CBC 类结构。
- **识别**：`0x9E3779B9`/`0x61C88647` 是 TEA 家族指纹；只加密前两块且后续块做 XOR 时，优先检查 `W0/W1` 是否被覆盖为链尾。
- **边界**：key 或轮数错误会导致 `T^0` 输出乱码；若输入不是 8 字节倍数或存在额外填充，需按实际长度补/去块。

## 检测与防御

- 该卡为逆向分析技法，不涉及产品漏洞。CTF/教学场景中，魔改 TEA 加链式 XOR 是可逆的，安全性来自 key 保密而非算法变形。
- 真实系统中不要自研 TEA/变体加密，使用标准 AEAD；密钥应通过 KMS/安全随机生成。
- 检测逆向难度：算法混淆（虚表、SMC、hook）可提高分析成本，但不能替代标准密码学。
