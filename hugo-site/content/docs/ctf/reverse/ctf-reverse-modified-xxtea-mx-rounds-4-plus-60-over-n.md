---
id: ctf-reverse-modified-xxtea-mx-rounds-4-plus-60-over-n
title: 魔改 XXTEA 识别与解密：delta 0x9E3779B9 + xor/shift 聚类认出 TEA 家族，MX 改为 (a>>3^b<<3)+(b>>4^a<<2) 且 key 下标 (p&2)^e、轮数 4+60/n
type: scenario
domain: ctf
path: ctf/reverse
technique: modified-xxtea-mx-shift-rounds-decryption
tags:
- ctf
- reverse
- crypto
- xxtea
- tea
- decryption
- 32bit
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1121
  verified_at: '2026-12-13T05:56:27+08:00'
  notes: 已通读原文并核对7张图(图05/07 移位/xor与MX结构、图04 PyLong_FromString常量数组)；卡片shift MX(>>3^<<3)+(>>4^<<2)、key下标(p&2)^e、rounds=4+60/n、sum逆序减回与原文exp逐行一致；本机按卡内PoC用原文32字密文+key[83,121,67,49]独立复算:rounds=5,解出可读flag明文；无比赛名/source/版本声明；dedup与custom-delta/gettickcount等TEA变体卡均非同一链
url: /docs/ctf/reverse/ctf-reverse-modified-xxtea-mx-rounds-4-plus-60-over-n/
draft: false
kb_aliases:
- XXTEA 解密
- 魔改 XXTEA
- TEA 家族识别
- MX 函数
- rounds=4+60/n
- delta 0x9E3779B9
---

## 一句话结论

在二进制/pyd 里看到 `0x9E3779B9` 与密集的 xor/移位运算即可判定为 TEA 家族；若轮函数是 `(((a>>3) ^ (b<<3)) + ((b>>4) ^ (a<<2))) ^ ((b^c) + (d[(e&2)^f] ^ a))`、轮数为 `rounds = 4 + 60/n`（n 为 32 位字数），就是标准 XXTEA 的魔改变体——按同样的 MX 与 key 下标从 `sum = rounds·delta` 起倒序逐轮减回去，即可把 32 位字数组还原成明文；本例密钥只取前 4 个字节。

## 原理

- **TEA 家族指纹**：delta `0x9E3779B9` 是 TEA/XTEA/XXTEA 的黄金比例常数；轮函数由移位、异或、加法与密钥下标选择构成。标准 XXTEA 的 MX 为 `((z>>5 ^ y<<2) + (y>>3 ^ z<<4)) ^ ((sum ^ y) + key[(p&3) ^ e] ^ z)`，本变体把两对移位量改成 `(a>>3 ^ b<<3)`、`(b>>4 ^ a<<2)`，密钥下标从 `(p&3)^e` 改成 `(p&2)^e`，其余结构相同。
- **XXTEA 加密回顾**：32 位字数组 `data[0..n-1]`，`rounds = 4 + 60/n`，每轮 `sum += delta`，`e = (sum>>3) & 3`，顺序对 `p=0..n-1` 更新 `data[p] += MX(prev, next, sum, key, p, e)`（prev 为上一字、next 为下一字，首尾循环）。本变体的 MX 即上述 `shift(a,b,c,d,e,f)`，其中 a=prev、b=next、c=sum、d=key、e=p、f=e。
- **解密即逆序**：从最后一轮开始，`sum = rounds·delta`，每轮按 `p = n-1 → 1` 用当前已知的 prev/next 减去 MX，再处理 `p=0`（prev = data[n-1]、next = data[1]），最后 `sum -= delta`。因为加密时每个 `data[p]` 只依赖"更新前的上一个字"和"尚未更新的下一个字"，逆序时两者都是已恢复值。
- **为什么 key 只取前四位**：XXTEA 只在 `key[(p&2)^e]` 处取一个 32 位字，`(p&2)^e` 的最大值为 3，因此 4 个 32 位字（或 4 字节按位取）就覆盖所有下标；本例把 14 字节 key 数组按字节索引，只用前 4 字节。
- **识别流程**：导入表/反汇编里 `PyNumber_Xor`、`PyNumber_Lshift`、`PyNumber_Rshift`（或原生 xor/shl/shr）成簇出现 + 常量 `0x9E3779B9` + 轮数表达式 `4 + 60/n` → 判 XXTEA；再看 MX 的两组移位量是否被改（3/3、4/2 而非标准 5/2、3/4）与 key 下标 `&2` 还是 `&3`。
- **本地复算**：按上述变体实现解密，32 个 32 位字与 4 字节 key 还原出可读明文（形如 `XXX{...}` 的 flag），说明 MX/轮数/下标判断正确。

## 触发条件

- 二进制/Cython pyd/脚本中看到 `0x9E3779B9` 常量、xor+移位轮函数、32 位掩码与 4 或更多字节的 key。
- 需要解密的密文是 32 位字数组（常见为 hex/十进制常量数组），长度 n 与轮数公式匹配。
- 已拿到 key（硬编码、外部输入或通过旁路/后门取得），长度至少 4 字节/4 个字。
- 已知或可推断变体细节（MX 移位量、密钥下标掩码、是否 `sum` 初值/轮数被改）。

## 利用步骤

1. 在反汇编/解包代码中搜索 `0x9E3779B9`，确认轮函数中的移位、异或、加法与 key 下标选择。
2. 提取变体参数：两对移位量、key 下标掩码（`&2` 还是 `&3`）、轮数公式（`4+60/n` 或魔改值）、累加方向。
3. 按 MX 写解密：`sum = rounds*delta`，每轮 `p=n-1..1` 用 prev/next 减去 MX，再 `p=0`，每轮末 `sum -= delta`。
4. 用 32 位掩码（`& 0xFFFFFFFF`）保证回绕；密钥按 4 字节/字索引。
5. 解出的字数组按小端/大端转字节，检查可读明文；失败时核对字节序与 MX 变体细节。

## PoC

```python
M = 0xFFFFFFFF

def shift(a, b, c, d, e, f):          # 变体 MX：a=prev, b=next, c=sum, d=key, e=p, f=e(sum)
    return ((((a >> 3) ^ (b << 3)) + ((b >> 4) ^ (a << 2)))
            ^ ((b ^ c) + (d[(e & 2) ^ f] ^ a))) & M

def dec(data, key):
    delta = 0x9E3779B9
    n = len(data)
    rounds = int(4 + 60 / n)
    s = (rounds * delta) & M
    first = data[0]
    for _ in range(rounds):
        e = (s >> 3) & 3
        for p in range(n - 1, 0, -1):
            prev = data[p - 1]
            data[p] = (data[p] - shift(prev, first, s, key, p, e)) & M
            first = data[p]
        prev = data[n - 1]
        data[0] = (data[0] - shift(prev, first, s, key, 0, e)) & M
        first = data[0]
        s = (s - delta) & M
    return data

enc = [4108944556, 3404732701, 1466956825, 788072761, 1482427973, 782926647,
       1635740553, 4115935911, 2820454423, 3206473923, 1700989382, 2460803532,
       2399057278, 968884411, 1298467094, 1786305447, 3953508515, 2466099443,
       4105559714, 779131097, 288224004, 3322844775, 4122289132, 2089726849,
       656452727, 3096682206, 2217255962, 680183044, 3394288893, 697481839,
       1109578150, 2272036063]
key = [83, 121, 67, 49]
pt = dec(enc[:], key)
print("".join(chr(v) for v in pt))     # 可读 flag
```

标准 XXTEA 的解密把 `shift` 换成标准 MX、下标 `(p & 3) ^ e` 即可。

## 变体与关联

- 标准 XXTEA/XTEA/TEA 的加解密结构；XTEA 的魔改变体（每轮额外异或 `sum+i`）见 [[ctf-reverse-apk-java-modified-xtea-round-counter-xor-decrypt]]，Java/APK 侧的变体见 [[ctf-reverse-apk-jni-username-xtea-hex-sse-compare]]、[[ctf-reverse-android-so-rc4-derived-xtea-cbc-decrypt]]。
- TEA 变体在 CTF crypto 侧的构造见 [[ctf-crypto-self-referential-key-tea-variant]]。
- 变体：轮数被改小/加大、`sum` 初值非 0、MX 的移位量再调整时，按同一"逐轮减去 MX"的原则重写即可；只需保证 key 下标覆盖范围与数组长度一致。
- 关联：从 Cython pyd 中恢复该算法的动态追踪手法见 [[code-analysis-reverse-python-extension-operator-overload-symbolic-trace]]。

## 检测与防御

- 识别：搜索 delta `0x9E3779B9`、轮函数中的移位/异或常量、`4+60/n` 形式的轮数表达式；导入表中 xor/shift API 成簇出现是高危信号。
- 防御/出题：不要把 flag 只依赖自定义 TEA 变体保护——算法一旦被识别（符号追踪/静态分析）即可解密；应按标准密码学使用带认证的加密（AES-GCM 等）并把密钥放在受保护边界。
- 分析侧：先判定标准/变体差异（MX、下标、轮数），再用明文格式（flag 头/可打印性）快速验证字节序与参数。
