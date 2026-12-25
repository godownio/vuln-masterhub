---
id: ctf-reverse-rc4-msvc-rand-tickcount-seed-bruteforce
title: RC4 密钥由 MSVC rand(GetTickCount 种子) 逐字符生成：离线枚举种子空间、按 flag{ 前缀筛出正确解密
type: scenario
domain: ctf
path: ctf/reverse
technique: rc4-msvc-rand-tickcount-seed-enumeration
tags:
- ctf
- reverse
- rc4
- prng
- rand
- seed-bruteforce
- windows
- msvc
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1031
  verified_at: '2026-12-10T07:44:03+08:00'
  notes: 已对照原文核对：IDA 字符表 qa0wserdf1tg9yuhjio2pklz8xbvcn4mPL7JKOIHUG3YTF6DSREAWQZX5MNCBV 长 62（图 img15 显示 0x3F 含 \0）；MSVC LCG 214013/2531011、(seed>>16)&0x7FFF、rand()%62 取 16 字符 key，本 verifier 独立复算 seed 1558281 -> jYvIcL6DHZmtcb3E 与 img16 运行结果一致，RC4 自逆 + flag{ 前缀筛选成立；skipped 的 MEGAcmd 取证与离线镜像伪装 journaled 两 merge 目标卡均 verified 且题面一致；无 sources/URL/文章ID
url: /docs/ctf/reverse/ctf-reverse-rc4-msvc-rand-tickcount-seed-bruteforce/
draft: false
kb_aliases:
- flag.txt.freefix
- freefix RC4
- MSVC rand 214013
- GetTickCount 种子
- 时间种子密钥爆破
- RC4 种子枚举
---

## 一句话结论

加密程序以 `GetTickCount()` 为种子调用 MSVC CRT 的 `rand()`（`state = state*214013 + 2531011 (mod 2^32)`，输出 `(state>>16) & 0x7FFF`），从 62 字符表逐字符取 16 字节 RC4 key 加密 `flag.txt.freefix`；逆向出字符表与 key 生成算法后，离线枚举种子（原文 1..1e7），对每个候选 key 做 RC4 解密并检查明文是否以 `flag{` 开头，即可唯一命中（种子 1558281，key `jYvIcL6DHZmtcb3E`）。

## 原理

- **密钥材料来自时间种子 PRNG**：程序用 `srand(GetTickCount())`，而 `GetTickCount()` 是系统启动后的毫秒数，样本在开机后不久执行时取值有限（1e7 ms 约 2.8 小时），种子空间可枚举。
- **MSVC rand 的确定性**：MSVC CRT 的 `rand()` 是线性同余：`new_seed = (seed * 214013 + 2531011) & 0xFFFFFFFF`，输出 `(new_seed >> 16) & 0x7FFF`；给定种子后整段输出完全可复算，与目标机器无关（不是加密安全 PRNG）。
- **key 构造**：程序循环 16 次，取 `chars[rand() % 62]` 拼成 16 字节 RC4 key（字符表 `qa0wserdf1tg9yuhjio2pklz8xbvcn4mPL7JKOIHUG3YTF6DSREAWQZX5MNCBV`，长度 62；IDA 中字符串长度为 0x3F 是含结尾 `\0`）。复算种子 1558281 可得到与原文运行结果一致的 key `jYvIcL6DHZmtcb3E`。
- **RC4 自逆**：RC4 的 KSA/PRGA 加解密同一运算；已知密文文件时，用每个候选种子生成 key 解密，明文有已知前缀 `flag{`，可直接作为筛选条件，命中即唯一。
- **为什么不用爆破 2^128**：key 不是随机生成而是由 32 位种子确定性派生，有效密钥空间塌缩为种子空间（≈1e7），复杂度从 2^128 降到 1e7 次 RC4。

## 触发条件

- 目标为 Windows/MSVC 程序（或同 LCG 实现的跨平台程序），使用 `GetTickCount`/`time` 等时间值作 `srand` 种子，并用 `rand()` 派生对称加密 key（RC4/AES 等）。
- 密文文件可获取（本例 `flag.txt.freefix`），明文有可校验的固定前缀/格式。
- 能从 IDA 静态还原字符表与 key 生成循环，或能确认 `rand()` 实现（MSVC 214013/2531011）。

## 利用步骤

1. IDA 分析程序：确认 `srand(GetTickCount())`、`rand() % 62` 索引字符表、循环 16 次生成 key，以及后续 RC4 KSA/PRGA 与文件读写。
2. 从 `.rdata` 提取字符表（`qa0ws...NCBV`，62 字符；注意 IDA 显示长度为 63 含 `\0`）。
3. 在 Python 中复现 MSVC rand（注意 32 位截断与 `>>16 & 0x7FFF`）与 key 生成，验证种子 1558281 得到 `jYvIcL6DHZmtcb3E`。
4. 枚举种子（如 1..1e7；可按目标环境 uptime 缩小范围），生成 key、RC4 解密，检查 `plaintext.startswith(b'flag{')`。
5. 命中后输出种子、key 与明文：`flag{hello_www.sierting.com_fodhaoijsa08324082}`。

## PoC

```python
chars = "qa0wserdf1tg9yuhjio2pklz8xbvcn4mPL7JKOIHUG3YTF6DSREAWQZX5MNCBV"  # 62 字符

def cpp_rand(seed):
    new_seed = (seed * 214013 + 2531011) & 0xFFFFFFFF   # MSVC LCG
    return (new_seed >> 16) & 0x7FFF, new_seed

def generate_key(seed):
    key, cur = [], seed
    for _ in range(16):
        r, cur = cpp_rand(cur)
        key.append(chars[r % 62])
    return ''.join(key)

def rc4_decrypt(key, ciphertext):
    S = list(range(256)); j = 0
    kb = [ord(c) for c in key]
    for i in range(256):
        j = (j + S[i] + kb[i % len(kb)]) % 256
        S[i], S[j] = S[j], S[i]
    i = j = 0; out = bytearray()
    for c in ciphertext:
        i = (i + 1) % 256; j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out.append(c ^ S[(S[i] + S[j]) % 256])
    return bytes(out)

ct = open("flag.txt.freefix", "rb").read()
for seed in range(1, 10000001):
    pt = rc4_decrypt(generate_key(seed), ct)
    if pt.startswith(b'flag{'):
        print(seed, generate_key(seed), pt)
        break
# 1558281 jYvIcL6DHZmtcb3E b'flag{hello_www.sierting.com_fodhaoijsa08324082}'
```

## 变体与关联

- **种子换成 `time(NULL)`/`srand(time(0))`**：种子窗口缩小到几十秒，可在同秒复算或小范围枚举；见 [[ctf-pwn-srand-time-rand-sequence-prediction]]。
- **key 直接由 rand 输出字节构成**（无字符表）：同样枚举种子复算，去掉 `chars[...]` 一步即可。
- **RC4 魔改/短 key 爆破**：见 [[ctf-reverse-rc4-inverted-sbox-add-xor-oracle-keystream]]、[[ctf-reverse-go-pic-rc4-short-key-png-header-bruteforce]]。
- **动态替代**：在调试器中下断点于 `srand` 调用处取参数，或 Hook `GetTickCount`/`rand` 直接得到 key，免枚举。
- **边界**：种子范围取决于目标运行时机；若程序在开机很久后运行，种子可能超过 1e7，需要扩大范围或按 uptime 估算；若 `rand()` 实现不是 MSVC（glibc/其他 CRT），需换成对应 LCG。

## 检测与防御

- **设计角度**：时间/uptime 等低熵值作 PRNG 种子再派生密钥，等价于把密钥空间压缩到可枚举范围；密钥材料必须来自 CSPRNG（如 `/dev/urandom`、`BCryptGenRandom`）。
- **对称加密**：RC4 已不安全且密钥派生可复现；敏感数据保护应使用带认证的加密（AES-GCM）与现代 KDF。
- **CTF/审计提示**：见到 `GetTickCount`/`time` 作 `srand` 种子 + `rand()` 派生 key 的模式，优先按"枚举种子 + 已知明文前缀校验"求解，而不是逆推 key。
