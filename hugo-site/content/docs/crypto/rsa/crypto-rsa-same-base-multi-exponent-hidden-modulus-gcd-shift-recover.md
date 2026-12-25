---
id: crypto-rsa-same-base-multi-exponent-hidden-modulus-gcd-shift-recover
title: 同一底数多指数隐藏模数：c_i^{e_j}−c_j^{e_i} 的 GCD 恢复 n，再按 n=next_prime(m<<s) 右移还原明文
type: scenario
domain: crypto
path: crypto/rsa
technique: same-base-multi-exponent-hidden-modulus-gcd-nextprime-shift-recovery
tags:
- crypto
- rsa
- gcd
- hidden-modulus
- nextprime
- exponent
- plaintext-shift
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1122
  verified_at: '2026-12-13T05:49:39+08:00'
  notes: 已对照原文15653 babyenc part1核对：交叉幂 c_i^e_j-c_j^e_i 的 GCD 恢复 477bit n、n>>310 得 flag{3e99c26b-efdd-4c 已用原文数据独立复算一致；与多底数同指数卡的区别表述已补入变体；标题别名正文无比赛名与flag
url: /docs/crypto/rsa/crypto-rsa-same-base-multi-exponent-hidden-modulus-gcd-shift-recover/
draft: false
kb_aliases:
- 隐藏模数 GCD 恢复
- 多指数交叉幂
- next_prime(m<<shift) 还原
- 同底数模幂泄露模数
- c_i^e_j - c_j^e_i
---

## 一句话结论

当题目用同一个随机底数 `tmp` 在不同指数 `e_i` 下做模幂 `c_i = tmp^{e_i} mod n` 却不公开 `n`，而 `n` 又被构造成 `next_prime(m << s)`（m 为明文整数）时：任意 `c_i^{e_j} − c_j^{e_i}` 都是 `n` 的倍数，对多组差值取 GCD 即可还原 `n`；由于素数间隙远小于 `2^s`，`n >> s` 就等于 `m`，明文直接还原，无需分解或私钥。

## 原理

- **同底数把模数变成公因数**：`c_i ≡ tmp^{e_i} (mod n)`，两边再取 `e_j` 次幂得 `c_i^{e_j} ≡ tmp^{e_i·e_j} (mod n)`；同理 `c_j^{e_i} ≡ tmp^{e_j·e_i} (mod n)`。两个指数相同的幂同余，所以 `n | (c_i^{e_j} − c_j^{e_i})`。单组差值可能还含 `tmp` 或其他因子，取多组差值的 GCD 即可得到 `n`（或其小倍数）。
- **为什么能直接得到明文**：题目把模数设计成 `n = next_prime(m << s)`，即 `m` 左移 `s` 位后取下一个素数。`m << s` 的低 `s` 位全为 0，而 `next_prime` 与它只差一个素数间隙（通常远小于 `2^s`），不会进位到第 `s` 位以上，因此 `n >> s == m`。
- **保护思路为什么失效**：把 `n` 当作秘密并不能隐藏它——模幂运算本身的同底数结构让 `n` 成为公开密文之间差值的公因数；只要指数不全相同，GCD 就能提取。
- **规模注意**：`c_i^{e_j}` 的位宽约为 `|n|·e_j`，指数较小时（几十到几百）用 Python 大整数直接算可行；指数很大时应先做代数化简或利用已知的模约减关系。

## 触发条件

- 给出至少两组 `(e_i, c_i)`，`c_i = tmp^{e_i} mod n`，同一个未知 `n`、同一个未知 `tmp`，指数不全相同且最好互素。
- 不公开模数 `n`，且 `n` 由明文派生（`next_prime(m << s)`、`prev_prime(m << s)`、`m·2^s ± 小偏移` 等）。
- 明文有可验证格式（flag 前后缀、可打印字符）。

## 利用步骤

1. 确认多组密文来自"同一底数 + 同一未知模数 + 不同指数"的模幂。
2. 计算若干组 `D_ij = c_i^{e_j} − c_j^{e_i}`（相邻对即可，也可全组合）。
3. 对 `D_ij` 依次求 GCD，得到 `n`；若结果带小因子，增加差值组数或去掉小素因子。
4. 按构造关系还原明文：`n >> s`（`next_prime` 情形），或对 `m << s` 附近的素数间隙做小范围枚举/夹逼。
5. `long_to_bytes(m)` 检查可打印与 flag 格式。

## PoC

```python
from math import gcd
from Crypto.Util.number import long_to_bytes

e = [43, 37, 53, 61, 59]
c = [304054249108643319766233669970696347228113825299195899223597844657873869914715629219753150469421333712176994329969288126081851180518874300706117, 300569071066351295347178153438463983525013294497692191767264949606466706307039662858235919677939911290402362961043621463108147721176372907055224, 294806502799305839692215402958402593834563343055375943948669528217549597192296955202812118864208602813754722206211899285974414703769561292993531, 255660645085871679396238463457546909716172735210300668843127008526613931533718130479441396195102817055073131304413673178641069323813780056896835, 194084621856364235027333699558487834531380222896709707444060960982448111129722327145131992393643001072221754440877491070115199839112376948773978]
shift = 310

ds = [pow(c[i], e[i + 1]) - pow(c[i + 1], e[i]) for i in range(len(e) - 1)]
n = ds[0]
for d in ds[1:]:
    n = gcd(n, d)

m = n >> shift          # n = next_prime(m << 310)
print(long_to_bytes(m))
```

（密文与参数为公开的题目输入；实际换题时替换 `e/c` 与 `shift`。）

## 变体与关联

- **构造关系变体**：`n = prev_prime(m << s)` 同样右移还原；`n = m·s ± 小偏移` 用除法/取模配小范围搜索；只泄露 `nextprime(m)`/`prevprime(m)` 的"模数与明文角色互换"枚举版本见 [[ctf-crypto-rsa-modulus-is-plaintext-adjacent-prime-gap-bruteforce]]。
- **与多底数同指数卡的区分**：[[ctf-crypto-multibase-power-gcd-modulus-lambda-dlp]] 是同一未知指数在多底数下利用底数间乘除关系（如 `2^{2m}-4^m`）构造 `n` 的倍数；本卡是同一底数在不同指数下做交叉幂（`c_i^{e_j}` 与 `c_j^{e_i}` 指数配平），两者构造方式与适用条件不同，不可互相替代。
- **同底数/同指数类攻击**：分别给出 `m^p mod n` 与 `m^q mod n` 时用费马小定理升幂求 gcd 见 [[crypto-rsa-m-power-p-and-q-hints-fermat-gcd-factor]]；多项式指数的费马降幂 gcd 见 [[ctf-crypto-rsa-fermat-little-theorem-polynomial-exponent-gcd]]。
- **边界**：若所有 `e_i` 相同，差值为 0 无效；若两组指数有公因子导致幂退化，改用互素指数对；指数极大时直接幂不可行，需先利用已知结构化简；若 `n` 与明文无派生关系，恢复 `n` 也只是得到模数。

## 检测与防御

- **检测**：接口返回多组"同底数不同指数"的模幂结果且不公开模数；实现中出现 `next_prime(m << s)` 一类"模数由明文派生"的写法。
- **防御**：模数应公开、固定并在协议中明确；不要依赖"隐藏模数"提供安全性；同一底数避免在不同指数下反复公开模幂结果；使用标准 RSA（大 e 或 OAEP 填充）并保证模数与明文无关。
