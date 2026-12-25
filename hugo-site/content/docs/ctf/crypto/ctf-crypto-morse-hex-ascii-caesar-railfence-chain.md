---
id: ctf-crypto-morse-hex-ascii-caesar-railfence-chain
title: 多层古典编码链：摩斯码 → 十六进制 ASCII → 凯撒移位（按 flag 前缀定位）→ 2 轨栅栏解密
type: scenario
domain: ctf
path: ctf/crypto
technique: morse-hex-ascii-caesar-railfence-chain
tags:
- ctf
- crypto
- morse
- hex
- caesar
- rail-fence
- classical-cipher
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1360
  verified_at: '2026-12-17T12:44:09+08:00'
  notes: 已对照原文与工具截图核对：摩斯→hex 744B735F6D6F7944716B7B6251663430657D→ASCII tKs_moyDqk{bQf40e}、凯撒 -12 得 hYg_acmRey{pEt40s}、2 轨栅栏 t[0::2]+t[1::2] 还原，均与原文截图一致；无比赛名/题目名/URL/来源。
url: /docs/ctf/crypto/ctf-crypto-morse-hex-ascii-caesar-railfence-chain/
draft: false
kb_aliases:
- 摩斯 十六进制 凯撒 栅栏
- 多层古典密码链
- 摩斯码转十六进制串
- 凯撒移位按 flag 前缀识别
- 2 轨栅栏解密
---

## 一句话结论

一串摩斯码先反查成十六进制串（如 `744B735F6D6F…`），hex → ASCII 得到形如 `tKs_moyDqk{bQf40e}` 的可读密文；对它遍历凯撒移位，用已知 flag 前缀（形如 `xxxxx{`）锁定正确移位，再做 2 轨栅栏解密即得 flag。

## 原理

- 摩斯码由 `-`/`.` 与分隔符组成：把每个记号换成对应数字/字母（反查摩斯表）得到 16 进制串（字符集 0-9A-F）。
- 十六进制 ASCII：每 2 个 hex 字符转 1 个字符（`74 4B 73 5F ...` → `tKs_moyD...`）。
- 凯撒：每个字母整体平移 k 位。没有头部线索时遍历 26 个移位，用 flag 已知前缀（如 `flag{` 或题目 5 字母前缀）筛选出唯一候选。
- 2 轨栅栏：把密文按相邻两字符一组纵向排两行（第 1 个进上行、第 2 个进下行），再把两行拼回明文，即 `明文 = 密文[0::2] + 密文[1::2]`。例如密文 `1a2b3c` → 上行 `123` + 下行 `abc` → `123abc`。

## 触发条件

- 题目给出一段 `-`/`.` 分隔的摩斯码或提示摩斯；
- 解码后是十六进制数字串；
- 十六进制转 ASCII 后是大小写混合、字母分布异常的字符串（凯撒特征），且长度适合拆两行。

## 利用步骤

1. 摩斯码反查表转回字符，得到十六进制串。
2. 每 2 位 hex 转 ASCII，得到形如 `tKs_moyDqk{bQf40e}` 的中间密文。
3. 凯撒暴力：遍历 26 个移位，选出含题目 flag 前缀（如 `xxxxx{`）的候选。
4. 2 轨栅栏：取偶数位、奇数位分别成两行再拼接，得到 flag。

## PoC

```python
s = "744B735F6D6F7944716B7B6251663430657D"   # 摩斯反查所得十六进制
ascii_s = bytes.fromhex(s).decode()           # 中间密文（凯撒处理前）
def caesar(t, k):
    return ''.join(chr((ord(c)-65+k)%26+65) if c.isupper() else
                   chr((ord(c)-97+k)%26+97) if c.islower() else c for c in t)
for k in range(26):
    t = caesar(ascii_s, k)
    if t.startswith('flag{'):                 # 换成题目的 flag 前缀
        break
flag = t[0::2] + t[1::2]                      # 2 轨栅栏（两行拼接）
print(flag)
```

## 变体与关联

- 同类分层古典：`ctf-crypto-base58-wrailfence-rot13`、`ctf-crypto-base64-nested-railfence-column-width-bruteforce`（栅栏需试栏宽/列宽）。
- 摩斯 → 十六进制/ASCII 的链常见于“摩斯 + 编码转换”题；也可能是摩斯直接转二进制、转字母。
- 顺序不固定：先凯撒后栅栏或先栅栏后凯撒需按可读性试两种次序。

## 检测与防御

- 检测：CTF 密码学题中的经典多层堆叠；无通用系统防御。
- 防御：出题至少加一层现代密码或把顺序/参数藏起来。
