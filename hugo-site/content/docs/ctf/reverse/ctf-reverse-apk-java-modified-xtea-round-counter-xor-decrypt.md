---
id: ctf-reverse-apk-java-modified-xtea-round-counter-xor-decrypt
title: APK Java 层魔改 XTEA：每轮额外异或 (sum+轮号)，解密按 31→0 倒序还原
type: scenario
domain: ctf
path: ctf/reverse
technique: modified-xtea-round-counter-extra-xor-reverse-decrypt
tags:
- ctf
- reverse
- apk
- android
- java
- xtea
- modified-crypto
- block-cipher
- little-endian
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1119
  verified_at: '2026-12-13T04:58:34+08:00'
  notes: 已通读原文并核对全部 3 张图（CyberChef RC4 syclover、JEB 资源 target 注释、RC4 Base64 解出 flag）；Java 运算符优先级推导与 (sum+i) 魔改项、31 到 0 倒序解密一致；PoC 经独立运行验证：demo1234 闭环互逆，且用原文 60 个 dword 与 key 成功还原出原题 flag（含赛事标记，卡内未写入）；无比赛名与泄漏字段
url: /docs/ctf/reverse/ctf-reverse-apk-java-modified-xtea-round-counter-xor-decrypt/
draft: false
kb_aliases:
- 魔改 XTEA
- XTEA 轮号异或
- (sum+i) 附加异或
- Java XTEA 逆向
- XTEA %08x hex 密文
- Android APK 加密校验逆向
---

## 一句话结论

APK 的 Java 层校验用 32 轮 XTEA 加密输入并与资源里的 hex 串比较，但每轮在标准轮函数结果上还额外异或了 `(sum + 轮号 i)`；该附加项与每轮的 sum、轮号一一绑定，解密必须从 `sum = delta*32` 出发按 i=31→0 倒序，逐轮先逆 v1（`key[(sum>>11)&3]`）再逆 v0（`key[sum&3]`），否则中间态对不上，结果全乱。

## 原理

- **XTEA 指纹**：32 轮循环、常量 1640531527（即 `0x9E3779B9` 的有符号值 `-1640531527`）、`(v<<4) ^ (v>>5)` 再与 `v` 相加、`key[sum & 3]` 与 `key[(sum >> 11) & 3]` 两套密钥索引、每轮 sum 变化 1640531527。这组特征足以把算法认成 XTEA 家族。
- **Java 运算符优先级陷阱**：源码写作 `v += (v1 << 4 ^ v1 >> 5) + v1 ^ key[v3 & 3] + v3 ^ v3 + v2;`。Java 中加法优先级高于移位、移位高于异或，因此实际语义是 `v0 += ((((v1<<4) ^ (v1>>5)) + v1) ^ (key[sum&3] + sum) ^ (sum + i))`，最后一项 `(sum + i)`（i 为循环变量/轮号）是标准 XTEA 没有的附加异或。
- **sum 更新方向**：`v3 -= 1640531527` 等价于 `sum += 0x9E3779B9`（32 位回绕递增），与标准 XTEA 的 sum 累加一致；只是写法用了负数常量迷惑分析者。
- **为什么必须倒序解密**：附加项依赖轮号 i，而 i 与当轮的 sum 固定对应。正向是从 i=0、sum=0 开始逐轮推进；解密只有从末轮开始（i=31 时加密用的 sum 已是 `delta*32`）反向迭代，才能复现每轮加密时的同一个 `(sum + i)`。如果把轮号写死、或 32 次套同一式子，第二轮起 sum 与 i 的组合就错了。
- **半轮顺序**：加密每轮先更新 v0（用自增前的 sum 与 `key[sum&3]`），再 `sum += delta`，再更新 v1（用自增后的 sum 与 `key[(sum>>11)&3]`）。解密反之：先逆 v1，再 `sum -= delta`，最后逆 v0。
- **有符号语义**：Java int 的 `>>` 是算术右移，加密中间值可为负；用 Python 等语言复现时须模拟 32 位有符号回绕与算术右移，否则移位结果与加法溢出行为不同。
- **密文编码**：每个 32 位密文块用 `String.format("%08x", v)` 输出，整串作为字符串资源（target）存放在 `strings.xml`；逆向时按每 8 个 hex 字符还原为一个 int（按补码解释）。

## 触发条件

- 校验逻辑在 APK 的 Java 层（jadx/JEB 可直接看到），点击回调调用加密函数后与资源字符串 `equals` 比较。
- 加密函数含 TEA 家族常量与结构：1640531527 / `0x9E3779B9`、`<<4`、`>>5`、32 轮、4 或 16 字节密钥。
- 轮函数末尾存在与循环变量（轮号）相关的异或项，或 sum 与轮号同时出现在同一表达式中。
- 密文以 `%08x` 拼接的 hex 字符串资源形式存在。

## 利用步骤

1. jadx/JEB 反编译 APK，定位按钮/点击回调，找到 `Enc.encrypt(input).equals(getResources().getString(target))` 之类的比较。
2. 进入 encrypt 方法：确认 32 轮 XTEA 骨架，记录密钥（如 4 字符字符串直接取 char）、delta 与魔改项 `^(sum + i)`。
3. 取密文：JEB 会在 int 常量后直接注释字符串资源；jadx 在 `resources.arsc/res/values/strings.xml` 中找对应资源。得到长 hex 串。
4. 按每 8 个 hex 字符切分并转 32 位 int（`%08x` 的逆过程，注意负值补码）。
5. 写解密函数：`sum = delta*32`；for i = 31 → 0：先逆 v1（用当前 sum、`key[(sum>>11)&3]`、附加项 `(sum+i)`），再 `sum -= delta`，再逆 v0（用新 sum、`key[sum&3]`、附加项 `(sum+i)`）；全程 32 位有符号。
6. 把解密出的 int 逐字符输出并拼接；将结果正向加密应能精确复现原 hex 串，作为正确性校验。

## PoC

加密/解密互逆闭环（与 Java 语义一致，已本地运行验证；把 `hexs` 换成资源串并按 8 字符一组转 int 即可解真题）：

```python
M = 0xFFFFFFFF
def s32(x):
    x &= M
    return x - 0x100000000 if x & 0x80000000 else x

DELTA = -1640531527  # Java int 形式的 0x9E3779B9

def encrypt_pair(v0, v1, key, rounds=32):
    v0 = s32(v0); v1 = s32(v1); s = 0
    for i in range(rounds):
        v0 = s32(v0 + (s32(((s32(v1 << 4) ^ s32(v1 >> 5)) + v1)
                          ^ s32(key[s & 3] + s) ^ s32(s + i))))
        s = s32(s + DELTA)            # Java: v3 -= 1640531527
        v1 = s32(v1 + (s32(((s32(v0 << 4) ^ s32(v0 >> 5)) + v0)
                          ^ s32(key[(s >> 11) & 3] + s) ^ s32(s + i))))
    return v0, v1

def decrypt_pair(v0, v1, key, rounds=32):
    v0 = s32(v0); v1 = s32(v1)
    s = s32(DELTA * rounds)           # 末轮加密时用到的 sum
    for i in range(rounds - 1, -1, -1):
        v1 = s32(v1 - (s32(((s32(v0 << 4) ^ s32(v0 >> 5)) + v0)
                          ^ s32(key[(s >> 11) & 3] + s) ^ s32(s + i))))
        s = s32(s - DELTA)
        v0 = s32(v0 - (s32(((s32(v1 << 4) ^ s32(v1 >> 5)) + v1)
                          ^ s32(key[s & 3] + s) ^ s32(s + i))))
    return v0, v1

key = [ord(c) for c in 'GEEK']        # 密钥为加密方法中硬编码的字符串
msg = 'demo1234'
outs = []
for i in range(0, len(msg), 2):
    outs += list(encrypt_pair(ord(msg[i]), ord(msg[i+1]), key))
print(''.join(format(x & M, '08x') for x in outs))   # %08x 拼接，与 APK 资源串同格式

# 真题：hexs = 资源串; data = [int(hexs[i:i+8],16) for i in range(0,len(hexs),8)]
# plain = []
# for i in range(0, len(data), 2):
#     plain += list(decrypt_pair(data[i], data[i+1], key))
# print(''.join(chr(x) for x in plain))
```

## 变体与关联

- 变体：附加异或项可换成 `(sum ^ i)`、`(sum + i * k)`、`(i << 8)` 等与轮号/轮次相关的形式；识别方法是把轮函数与标准 XTEA 逐项对齐，只保留差异项。
- 变体：delta 可替换为任意常量，或轮数改为 16/64；一律以反编译中的循环次数与立即数为准。
- 变体：sum 初值不为 0（跨块链式），需从最后一块向前解并调整初始 sum。
- 关联：[[ctf-reverse-apk-jni-username-xtea-hex-sse-compare]]（Android native XTEA + hex 密文比较，标准轮函数）。
- 关联：[[ctf-reverse-modified-tea-custom-delta-little-endian-decrypt]]（TEA 自定义 delta 变体）。
- 关联：[[ctf-reverse-sm4-round-extra-xor-tea-delta-rawfile-image]]（分组算法轮函数额外异或常量的另一种魔改）。
- 关联：[[ctf-reverse-tea-delta-gettickcount-fixed-value]]（delta 被运行时值替换的变体）。
- 边界：若 Java 代码中 `>>` 位置在反编译里被改写（如 `>>>` 逻辑右移），须按字节码 `shr-int`/`ushr-int` 确认；密文 hex 为大端书写但 int 内存序需还原时注意字节序。

## 检测与防御

- 逆向侧校验：用还原明文正向加密应得到原 hex 串；若只有部分字节可打印，优先检查 sum 初始值、轮号方向（31→0 vs 0→31）与算术右移。
- 检测信号：Java 层出现 `1640531527`、`0x9E3779B9`、`<< 4`、`>> 5` 组合与 32 轮循环；轮函数多出与循环变量相关的异或；资源中含超长 hex 字符串。
- 防御视角：客户端加密校验只能提高分析成本；密钥与判定材料不应随包分发在同一信任域，授权判断应放服务端。
