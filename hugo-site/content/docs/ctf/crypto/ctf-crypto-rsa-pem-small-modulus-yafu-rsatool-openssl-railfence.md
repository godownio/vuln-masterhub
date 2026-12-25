---
id: ctf-crypto-rsa-pem-small-modulus-yafu-rsatool-openssl-railfence
title: RSA 公钥 PEM 到明文：openssl 取 N/e → yafu 分解 256 位小模数 → rsatool 生成私钥 → openssl 解密 → 栅栏还原
type: scenario
domain: ctf
path: ctf/crypto
technique: rsa-pem-small-modulus-yafu-rsatool-decrypt-railfence
tags:
- ctf
- crypto
- rsa
- yafu
- rsatool
- openssl
- rail-fence
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1301
  verified_at: '2026-12-15T10:59:56+08:00'
  notes: 已对照原文核对；图 07 输出 Modulus(256 bit)=BF7BCADE...3CA92291、Exponent 65537 与卡片 PoC 完全一致，明文串 }Y!s04tEP{ygraCl_f 一致；dedup 与 ctf-crypto-rsa-unknown-e-rail-fence-filter(0.9302, 未知e+栅栏) 及 crypto-rsa-ssh(0.9035) 差异理由成立；非组件类无版本字段。
url: /docs/ctf/crypto/ctf-crypto-rsa-pem-small-modulus-yafu-rsatool-openssl-railfence/
draft: false
kb_aliases:
- RSA 小模数分解
- openssl rsa -pubin -text -modulus
- yafu 分解 RSA
- rsatool 生成私钥
- 栅栏加方向
- easy_RSA
---

## 一句话结论

题给 `public.pem` 与 `flag.enc`：`openssl rsa -pubin -text -modulus -in public.pem` 读出 Modulus（N）与 Exponent（e）；N 只有 256 位可直接用 yafu 分解出 p、q，用 rsatool 以 (p,q,e) 生成私钥 pem，`openssl` 解密 flag.enc 得到栅栏密码串，栅栏还原即 flag。

## 原理

- RSA 公钥 PEM 里的 `n`、`e` 可直接解析：`openssl rsa -pubin -text -modulus` 同时给出 Modulus 十六进制与 e（例子中 e=65537）。
- 安全强度弱于约 1024 位的模数可被通用数域筛/二次筛在合理时间分解；256 位的 N 用 yafu（自带 pollard/qs 等）很快出 p、q。
- 已知 p、q、e 即可算出 d（`d = e^-1 mod (p-1)(q-1)`，rsatool 也可从模数/指数生成私钥 PEM）。
- 用私钥对 `flag.enc` 解密（openssl pkeyutl/rsautl 或 rsatool 自带 decrypt）得填充去后的明文串；明文是栅栏（rail fence）换位串，按提示的方向/栏数重排恢复 flag。

## 触发条件

- 给出 RSA 公钥（pem/der）与密文（enc/bin），无更多参数。
- 模数偏小（如 256 位 / 512 位）可被分解，或存在弱因子结构。
- 解出的明文字符集像是换位后的 flag（`flag{` 字母打散）。

## 利用步骤

1. `openssl rsa -pubin -text -modulus -in public.pem` → 记下 Modulus（hex）与 Exponent。
2. `yafu "factor(<N>)"`（或 `factordb`）分解出 p、q。
3. 用 rsatool：`python rsatool.py -p <p> -q <q> -e 65537 -o key.pem` 生成私钥。
4. 解密：`openssl rsautl -decrypt -inkey key.pem -in flag.enc`（或 `openssl pkeyutl -decrypt`）得字符串，如 `}Y!s04tEP{ygraCl_f`。
5. 对结果做栅栏（rail fence）还原（按提示方向/栏数遍历），得 flag。

## PoC

```bash
openssl rsa -pubin -text -modulus -in public.pem
# Modulus=BF7BCADE163E91CEFC32B4B142E6C0088E3E247BAEB695AF7DC535D43CA92291
# Exponent: 65537 (0x10001)

yafu "factor(0xBF7BCADE163E91CEFC32B4B142E6C0088E3E247BAEB695AF7DC535D43CA92291)"
# 得 p、q

python rsatool.py -p <p> -q <q> -e 65537 -o key.pem
openssl rsautl -decrypt -inkey key.pem -in flag.enc
# 得栅栏串，按方向/栏数还原出 flag
```

## 变体与关联

- 变体：明文再套一层换位/编码（栅栏 W 型/直排、ROT13、base58 等）按提示继续解；N 稍大用 Fermat/共模/低指数等攻击。
- 关联：[[ctf-crypto-rsa-unknown-e-rail-fence-filter]]（未知 e 爆破 + 栅栏）、[[crypto-rsa-ssh-public-key-close-prime-factor-rebuild-private-key]]（yafu 分解 SSH 公钥重建私钥）、[[ctf-crypto-base58-wrailfence-rot13]]（多层编码链）。
- 边界：N 达到 1024 位以上且无弱点时 yafu 不可行；密文若是 OAEP 填充，-decrypt 的默认 PKCS#1 v1.5 参数需相应调整。

## 检测与防御

- （CTF 型）拿到 RSA 题先 `openssl` 解析模数长度，太小直接分解。
- 实际系统：RSA 模数至少 2048 位；不要复用/公布小模数公钥；私钥用正规流程生成并保护。
