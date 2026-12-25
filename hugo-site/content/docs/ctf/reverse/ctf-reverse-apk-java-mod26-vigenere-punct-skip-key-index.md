---
id: ctf-reverse-apk-java-mod26-vigenere-punct-skip-key-index
title: APK Java 层 mod 26 密钥位移校验逆推：跳过 _{} 原样保留，密钥下标仍按整串位置取模
type: scenario
domain: ctf
path: ctf/reverse
technique: apk-java-mod26-keyed-shift-inverse
tags:
- ctf
- reverse
- apk
- android
- java
- vigenere
- mod26
- classical-cipher
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1159
  verified_at: '2026-12-13T13:32:38+08:00'
  notes: 已对照原文与10张图片核对；Java变换式与密钥下标口径一致，PoC本地复算通过
url: /docs/ctf/reverse/ctf-reverse-apk-java-mod26-vigenere-punct-skip-key-index/
draft: false
kb_aliases:
- Java 层加密校验
- mod 26 密钥位移
- checkin 函数逆推
- 密钥下标整串对齐
- 密文常量逐位减 key
---

## 一句话结论

APK 校验逻辑在 Java 层时，先反编译找到硬编码密文常量与短密钥；若 checkin 对输入逐字符做 `(key[i % len] - 97 + c - 97) % 26 + 97`、并对 `_`、`{`、`}` 三种字符原样透传，则逆推只需对小写字母做 `(c - key[i % len]) % 26 + 97`、其余字符原样拼接——关键坑是跳过符虽然不参与变换，却仍然消耗一个密钥下标（以整串位置取模），逆推必须用同一口径，否则分隔符后的解密全部错位。

## 原理

- **校验形态**：`onStart` 里 `this.cipher = "fatd{...}"` 保存密文；`checkin(String s)` 把待校验串逐字符变换到 `arr_c1` 后与密文比较（等价于“加密输入 == 密文常量”），因此密文就是 flag 的加密结果。
- **变换是加法维吉尼亚**：`arr_c1[v] = (char)((arr_b[v % arr_b.Length] - 97 + arr_c[v] - 97) % 26 + 97)`，其中 `arr_b` 是硬编码密钥（如 8 字节字符串）的 bytes。密钥字母与输入字母都归一到 0..25 后相加模 26，得到密文字母。
- **分隔符透传但不让位**：`switch` 中 `case 0x5F('_') / 0x7B('{') / 0x7D('}')` 直接跳到写回分支原样保存；其他非小写字母则 `break` 终止循环。循环变量 `v` 每轮都 `++`，所以被透传的符号同样占掉一个密钥位置，密钥不会在分隔符处重新对齐。
- **逆推**：模 26 加法可逆，逆运算为减法；Python 的 `%` 对负数返回非负余数，直接 `(ord(c) - ord(key[i % len])) % 26 + 97` 即可，不需要手动 +26。
- **为什么成立**：每位独立变换、密钥与密文都硬编码在客户端，且没有不可逆操作；这是纯替换类校验，反编译后按位求逆即可还原。

## 触发条件

- 校验逻辑在 APK 的 Java/Kotlin 层，jadx/JEB 能直接看到密文字符串常量与逐字符循环。
- 密文与输入同长度，字符集为小写字母加 `_`、`{`、`}`。
- 变换是模 26 的加减（可能以 `- 97` / `+ 97` / `% 26` 形式出现），且存在对花括号/下划线的透传分支。

## 利用步骤

1. jadx/JEB 打开 APK，从 `onStart`/`onCreate`/点击回调找到密文常量（`this.cipher = "..."` 或资源字符串），从 `checkin`/`verify` 方法抄出密钥与变换式。
2. 确认分隔符处理与密钥下标口径：`v % key_len` 中的 `v` 是否包含被透传的符号。本题包含，即分隔符也消耗密钥位置。
3. 按变换方向写逆推：Java 是 `(key + c) % 26` 则逆推减 key；若写成 `(c - key) % 26` 则逆推加 key。
4. 用还原出的明文按 Java 逻辑正向加密，应逐字节得到原密文；不一致时优先检查密钥下标偏移、大小写分支与取模方向。

## PoC

```python
enc = "fatd{sm_cgrmvc_ylvhokhuk_gxsgffc_wtec}"
key = "aptxcony"
out = []
for i, ch in enumerate(enc):
    if 'a' <= ch <= 'z':
        out.append(chr((ord(ch) - ord(key[i % len(key)])) % 26 + 97))
    else:
        out.append(ch)
print(''.join(out))  # flag{ez_crypto_algorithm_reverse_haha}
```

说明：密文与密钥来自题目样本，脚本按原文变换逻辑改写；已本地运行验证输出与题目语义一致。

## 变体与关联

- **口径变体**：密钥下标只在真正处理的字母上推进（跳过符不消耗），或只在花括号内推进——与本题相反的写法同样常见，必须以代码中的下标变量为准，并用密文往返验证。
- **方向变体**：`(key - c) % 26`、`(c + key) % 26` 及带符号常量偏移的写法都要按 Java 语义先化简再求逆。
- **范围变体**：大小写分别处理（A-Z 保持大写），或按可打印 ASCII（0x20–0x7E，模 95）做位移动。
- **关联卡片**：[[ctf-reverse-apk-java-modified-xtea-round-counter-xor-decrypt]]（同为 APK Java 层校验逆向，分组密码版本）、[[ctf-crypto-vigenere-caesar-digit-letter-branch-counter-scope]]（密钥计数器作用范围的经典坑）。
- **边界**：若密文/密钥放在 native 层或经资源加密，需先解出；纯客户端校验也可用 Frida hook 比较函数直接拿到明文。

## 检测与防御

- **解题侧**：先判断密文常量是“明文相等比较”还是“加密后相等比较”；还原后一定做正向回代。
- **检测特征**：Java 层出现 `% 26`、`- 97`、`+ 97`、`0x5F/0x7B/0x7D` 的 case 透传分支与硬编码短密钥。
- **防御视角**：客户端字符替换不构成安全边界，密钥与判定材料随包分发即可被还原；授权/敏感判断应放服务端，客户端只保留展示逻辑。
