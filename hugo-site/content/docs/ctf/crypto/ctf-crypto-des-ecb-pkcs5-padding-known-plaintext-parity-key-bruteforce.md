---
id: ctf-crypto-des-ecb-pkcs5-padding-known-plaintext-parity-key-bruteforce
title: DES-ECB 满块 PKCS5 填充（08×8）当已知明密文对 + DES 奇偶位等价类：小写字母密钥空间 26^8 折半成 13^8 爆破恢复 DES 密钥
type: scenario
domain: ctf
path: ctf/crypto
technique: des-ecb-pkcs5-padding-known-plaintext-parity-bruteforce
tags:
- ctf
- crypto
- des
- ecb
- pkcs5
- padding
- known-plaintext
- key-bruteforce
- parity-bit
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1411
  verified_at: '2026-12-20T07:27:55+08:00'
  notes: 已对照原文及9张截图核对（图03 分页 ?s= 前64bit相同；图04 3ca92540eb2d0a42 命中18处；图08 web.py reparam eval 源码；图05/07 get_posts limit→db.select；图09 ls 输出含 read_flag）；已修正 DES 奇偶位等价类配对（b/c、d/e…x/y 12 对 + a、z 单独类共14类；原文代表集 acegikmoqsuwy 13 字符未含 z 类）与 PoC 注释笔误；未实际复现爆破
url: /docs/ctf/crypto/ctf-crypto-des-ecb-pkcs5-padding-known-plaintext-parity-key-bruteforce/
draft: false
kb_aliases:
- DES ECB 填充块已知明文爆破
- DES 密钥奇偶位 13^8
- DES 56 位有效密钥 等价类
- 0808080808080808 密文块
- DES 小写字母密钥爆破
- DES ECB 密钥恢复
---

## 一句话结论

当应用用 DES-ECB 加密参数（如页面里一串 64bit 分组密文）且已知密钥为字母/小写字母时：利用 ECB 下相同明文块产出相同密文块，密码末尾反复出现的同一 64bit 密文块（示例 `3ca92540eb2d0a42` 出现 18 次）即 PKCS5 满块填充 `08×8` 的加密结果，得到一组已知明密文对；再按 DES 密钥每字节最低位是无效奇偶校验位把 26 个小写字母折成等价类（b/c、d/e…x/y 12 对 + a、z 单独类 = 14 类；文章取 13 字符代表集 `acegikmoqsuwy`，未含 z 类），`26^8≈2^38` 的空间按 `13^8≈2^30` 枚举，直接 `DES.decrypt(块)==08×8` 爆破即可恢复（等效）密钥，最后在等价类里挑出有意义的拼写得到真正密钥。

## 原理

- **ECB 与 PKCS5 填充**：分组 64bit 的 DES 在 ECB 模式下逐块独立加密，相同明文块 → 相同密文块。应用 `encrypt()` 按 `length = 8 - (len(s) % 8); s += chr(length)*length` 做 PKCS5 填充；当明文长度正好是 8 的倍数时会补 8 个 `0x08`。因此凡是长度恰好对齐的密文，末尾都带有同一个“填充块”的密文（文章在 `limit=10` 的多个链接密文末尾发现同一块 `3ca92540eb2d0a42` 出现 18 次，确定其为 `E_K(08 08 08 08 08 08 08 08)`）。
- **已知明密文对 → 密钥搜索**：`E_K(08×8)=3ca92540eb2d0a42` 变成一个完备的密钥验证器：任意候选密钥只要 `DES.decrypt(3ca92540eb2d0a42, K)==08×8` 即为等效密钥（单一明密文对即可验证，无需还原对话内容）。
- **DES 奇偶位折半**：DES 名义密钥 64bit，但每字节最低位是奇偶校验位，DES 算法不使用 → 有效密钥 56bit。ASCII 小写字母 `b`=0x62 与 `c`=0x63、`d`=0x64 与 `e`=0x65……只在最低位不同，作为 DES 密钥字节完全等效（`a`=0x61 与 `z`=0x7A 在 a–z 内没有仅差最低位的同伴，各自单独一类）：26 个字母共 14 个等价类（b/c、d/e…x/y 12 对 + a + z）。文章取代表集 `acegikmoqsuwy`（13 个字符，覆盖 {a} 与 12 对共 13 类，未含 z 类），据此把 `26^8≈2^38` 降到 `13^8≈2^30` 枚举（文章跑单线程 3 小时左右；hashcat 可秒级）。
- **歧义与真密钥**：命中的等效密钥（文章得到 `megooaso`）不一定是出题者的原串——等价类里把每个字符换成同对中另一个（如 n/o、r/s：`megooaso` ↔ `megnnaro`）解出的一样对；把所有等价拼写列出来按“像单词/语义”挑出真正密钥（示例 `megnnaro`）。文章提示“密钥是小写字母”，未给提示时 2^56 不可爆破。
- **为什么能定位到该块**：URL 参数密文 `?s=` 的前 64bit 常相同（明文前缀 `u=...` 相同），说明明文是 `urlencode` 后的查询串；同一 8 字节块在多个密文末尾重复即 padding 块——这是 ECB 侧信道式的“密文块指纹”。

## 触发条件

- 应用用 DES-ECB 加密可见密文（hex/base64），攻击者能收集多段密文。
- 存在大量密文共享同一末尾 8 字节块（明文长度恰好对齐 8 字节分组 → 8 字节 `0x08` PKCS5 填充），或能猜到某段明文（如 `u=<固定前缀>`）。
- 密钥空间受限（文章给提示：密钥为小写字母 / 字符集受限），能承受 2^30 级搜索。
- 允许对候选密钥做一次 DES 解密验证（本机离线）。

## 利用步骤

1. 收集密文（页面 `?s=<hex>` 等），按 8 字节分块看是否多段末尾/同位置出现同一个块（示例 `3ca92540eb2d0a42`）。
2. 由“相同密文块=相同明文块”推断该块是 PKCS5 满块填充 `08×8`；得到已知明密文对 `E_K(08×8)=块`。
3. 把密钥字符集按 DES 奇偶位等价类折叠：小写字母取文章代表集 13 个字符（`acegikmoqsuwy`：a 一类，c,e,…,y 各代表 b/c、d/e…x/y 一对；z 单独一类未列入）。
4. 枚举 13^8 个候选密钥，对密文块 `DES.decrypt` 比较是否等于 `08×8`；命中即为等效密钥。
5. 在该等价类内枚举每个字符的另一种写法（成对字符 2 选 1；a 无同伴），按可读词/语义挑出真正的密钥（示例 `megnnaro`）。
6. 用密钥解密其它密文验证（还原出 `m=r`/`u=` 等参数结构，并可用于后续伪造加密参数）。

## PoC

```python
from itertools import product
from Crypto.Cipher import DES

ct_block = "3ca92540eb2d0a42".decode("hex")   # E_K(08*8)（文章多个密文末尾的重复块）
pad      = "\x08" * 8

# 小写字母按 DES 最低奇偶位取等价类代表（b/c、d/e…x/y 12 对 + a、z 单独类；文章代表集 acegikmoqsuwy 覆盖 13 类，未含 z）
classes = "acegikmoqsuwy"

for tup in product(classes, repeat=8):
    key = ''.join(tup)
    if DES.new(key, DES.MODE_ECB).decrypt(ct_block) == pad:
        print("equivalent key:", key)
        break
# 再在同一等价类里换用每对的另一个字母列出所有等效拼写，挑语义单词（文章得到 megnnaro）
```

```python
# 文章原始写法（单线程嵌套循环，验证核心同上一段）
from Crypto.Cipher import DES
list = "acegikmoqsuwy"
# for a in list: ... (8 层) key=a+b+c+d+e+f+g+h
#   obj = DES.new(key); if obj.decrypt("3ca92540eb2d0a42".decode("hex")) == "\x08"*8: print key; exit()
```

## 变体与关联

- 等价字符集：除小写字母外，任何“仅最低位不同”的字符对（数字/大写/符号）都按同样规则折叠；若提示是小写字母且允许 `a-z`，完整为 14 类（14^8），文章代表集枚举为 13^8。
- 加速：`hashcat -m 14000`（DES）配合掩码/字典可秒级；文章作者在 Python 单线程下约 3 小时。
- 相同思路可用于 AES 的 ECB 填充块已知明文（16×0x10）与受限密钥空间爆破（见 [[ctf-crypto-aes-ecb-duplicated-char-circular-xor]] 等其他 ECB 侧信道卡）；DES 特殊性在于 8 个奇偶位让字母表减半。
- 应用层联动：若同一套密钥还用于加密应用请求（如页面参数），恢复密钥后可继续伪造参数进而触发框架层漏洞（如 web.py reparam eval → 见 [[web-python-framework-webpy-reparam-eval-expression-injection-rce]]）。
- **边界**：密文不是 ECB（CBC/CTR 等）时相同明文块不产出相同密文；无已知明文对/填充块不唯一（无 8 的倍数）时不可用；密钥字符集未受限且无提示时 2^56 不可行。

## 检测与防御

- **CTF/应用侧**：不要把密钥限制在过低熵空间并写入提示；用 AES/随机 128-bit+ 密钥；ECB 改为带随机 IV 的 CBC/CTR/GCM 或先 HMAC。
- **审计/设计**：避免把同一密钥直接用于加密明文参数且暴露大量密文（给已知明文/分组指纹攻击提供条件）；密钥派生用 KDF 增加熵。
- **识别特征（分析方）**：密文等长分组、跨密文相同块重复、末尾固定块 → ECB + 固定填充；DES 密钥奇偶位等价可用任意等价字符替换验证。
