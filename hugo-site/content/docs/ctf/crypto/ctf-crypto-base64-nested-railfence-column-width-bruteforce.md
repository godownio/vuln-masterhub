---
id: ctf-crypto-base64-nested-railfence-column-width-bruteforce
title: 多层 Base64 套娃剥壳后接栅栏换位：按总长因数枚举每栏字符数（2/4/5/10）暴力解出 flag
type: scenario
domain: ctf
path: ctf/crypto
technique: base64-nested-railfence-column-width-bruteforce
tags:
- crypto
- base64
- rail-fence
- transposition
- bruteforce
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1340
  verified_at: '2026-12-17T01:36:59+08:00'
  notes: V1340 已对照原文全文与 27 张截图核对：剥壳串 fB__l621a4h4g_ai{&i}（图23）、2 字一栏 f_l2ahga{iB_6144_i&} 均一致；修正：4 字一栏结果按图24 应为 flag{B64_&_2hai_14i}（原漏 &_）；dedup new 复核成立；原文未给受影响版本。未实机复现。
url: /docs/ctf/crypto/ctf-crypto-base64-nested-railfence-column-width-bruteforce/
draft: false
kb_aliases:
- base64 套娃 栅栏
- 嵌套 base64 后栅栏密码
- 栅栏 栏数 因数 爆破
---

## 一句话结论

密文先反复 Base64 解码（解出来仍是 Base64 就继续，直到解码失败或出现非 Base64 字符），剥到一串字符集像 flag 但顺序错乱的串后按栅栏/列换位处理：每栏字符数（栏宽）必须整除串长，对长度因数（如 20 → 2/4/5/10）逐一暴力解密即可得到 flag。

## 原理

- Base64 套娃识别：对输入做一次 Base64 解码，若结果仍只含 Base64 字符集且可继续解码就继续，直到失败或结果可读。
- 剥壳后得到如 `fB__l621a4h4g_ai{&i}` 这类顺序错乱的串（字符构成是 flag 字符，只是被换位），属于列换位/栅栏类。
- 换位参数必须是串长的因数：长度 20 时每栏字符数只能是 1/2/4/5/10/20。逐一按栏宽分栏、按列读出候选明文。
- 原文在线工具（“能读懂这段内容吗？”页面，输入每栏字符数并要求是字符总数的因数，点“暴力解密”）：2 字一栏得 `f_l2ahga{iB_6144_i&}`，4 字一栏得 `flag{B64_&_2hai_14i}`，5/10 字一栏为乱码——正确栏宽为 4。

## 触发条件

- 密文为多次 Base64 编码结果（每解一层仍像 Base64）。
- 剥壳后的串字符集是 flag 字符但顺序错乱（换位类）。
- 串长较短，可对因数栏宽暴力枚举。

## 利用步骤

1. 循环 Base64 解码直到不再是 Base64，得到中间串。
2. 观察字符集与长度（20），列出长度因数 2/4/5/10 作为候选栏宽。
3. 对每个栏宽做栅栏/列换位还原，寻找 `flag{` 开头的候选。
4. 得到 flag。

## PoC

```python
import base64
s = "<密文>"
while True:
    try:
        d = base64.b64decode(s).decode()
        print(d)
        s = d
    except Exception:
        break
```

```text
# 剥壳后：fB__l621a4h4g_ai{&i}   （长度 20）
2字一栏：f_l2ahga{iB_6144_i&}
4字一栏：flag{B64_&_2hai_14i}     <- 正确
5字一栏、10字一栏：乱码
```

## 变体与关联

- 变体：栏宽枚举不出时换 W 型（蛇形）栅栏、一般列置换；多层编码可能夹 ROT13/base58。
- 关联：[[ctf-crypto-base58-wrailfence-rot13]]（多层编码链 Base58→W 型栅栏→ROT13）、[[ctf-crypto-rsa-pem-small-modulus-yafu-rsatool-openssl-railfence]]（RSA 解密后接栅栏还原）、[[crypto-classical-pigpen-variant-fence-column-decode]]（三列栅栏）。
- 边界：换位参数不是长度因数（有填充/删字符）时需先确定实际长度。

## 检测与防御

- 分析侧：可疑字符串先多层 Base64 探测，再按换位类做因数枚举，用 flag 前缀校验。
- 出题侧：不要只用单一换位+套娃；可在套娃中混入非标准字符集或改变长度。
