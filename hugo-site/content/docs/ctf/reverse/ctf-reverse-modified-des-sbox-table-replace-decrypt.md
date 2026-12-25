---
id: ctf-reverse-modified-des-sbox-table-replace-decrypt
title: 魔改 DES S 盒逆向：比对标准表定位改动，照 .so 表重建 DES 解密校验口令
type: scenario
domain: ctf
path: ctf/reverse
technique: modified-des-sbox-table-replace-decrypt
tags:
- ctf
- reverse
- apk
- so
- des
- sbox
- crypto-reverse
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1028
  verified_at: '2026-12-10T06:23:28+08:00'
  notes: 已对照原文核对：sub_ADC 为魔改 DES（IP/PC/EP/P 表 + 16 轮 Feistel，S 盒若干字节被替换且查表位序非标准），key 为用户名 @dm1n234（0x3433326e316d6440），4 个密文块 ECB 解密得 93b4001b2418fd2398ab73e51fc44968，与原文 PoC 一致；与魔改 RC4/AES 及标准 DES 识别卡均不同，独立成立。
url: /docs/ctf/reverse/ctf-reverse-modified-des-sbox-table-replace-decrypt/
draft: false
kb_aliases:
- 魔改 DES
- 自定义 S 盒 DES
- DES S 盒替换
- MedSecureAdmin DES
- sub_ADC DES
- 魔改 DES 解密
---

## 一句话结论

APK 的密码校验在 native `sub_ADC` 中实现：整体结构是 DES（IP/PC-1/PC-2/E/P 置换表与 16 轮 Feistel 均可识别），但 8 个 S 盒中有若干字节被替换成非标准值；把 .so 里的 S 盒表原样抄进一份标准 DES 实现并替换 `S_box`，用另一字段（本案为用户名 `@dm1n234`）当 64 位 key 解密硬编码密文块，即可还原口令 `93b4001b2418fd2398ab73e51fc44968`。

## 原理

- DES 的实现特征非常固定：`IP` 初始置换、`PC-1`/`PC-2` 选位置换、`E` 扩展置换、`P` 置换、16 轮 `L/R` Feistel，以及 8 个 4×16 的 S 盒。反向时只要认出这些表，就能确定是 DES 家族。
- 魔改点是 S 盒：作者把表中部分 4 bit 值替换成别的值（或用等价变换打乱索引），使标准 DES 库解不出正确结果。逆向时把 .so 中 `S[256]`（8 个 S 盒拼成的 256 字节表）抽取出来，与标准 DES S 盒逐字节 diff，即可看到改动位置；直接用抽取的表替换标准实现中的 S 盒即可。
- 本案更隐蔽的一点：`sub_ADC` 的 S 盒查表不是教科书写法，而是把 48 bit 输入按特定移位/掩码拼出 6 bit 索引（反编译中可见 `(v24 >> 12) & 0x20 | (v24 >> 8) & 0x10 | ...` 以及 `v24 ^ 0x47` 等），实现与 `S_transformation` 的位序强绑定。因此不能只替换表就套用通用库里"按 6 bit 分组"的标准逻辑，需照 .so 的位提取方式重写查表，或按标准 DES 的位序重新映射表。
- key 的来源也来自程序其它状态：本案 key 是登录用户名 `@dm1n234` 的 8 字节（`0x3433326e316d6440`），密文是 4 个 64 位块；用魔改 DES 解密这 4 块得到 password 字符串。
- **为什么可行**：DES 的混淆完全来自 S 盒与置换，只要还原出实际使用的表和位序，算法就是确定可逆的；魔改只提高静态识别难度，不改变可逆性。

## 触发条件

- native 校验函数含 DES 形状的置换表/Feistel 结构，但标准 DES 解密结果错误。
- 能从 .so/.data 抽取 S 盒表（256 字节或 8×64）并与标准表比较出差异。
- 知道 key 的来源（另一输入字段、常量、派生值）与密文块。
- 密文分组为 8 字节、ECB 模式（本案）。

## 利用步骤

1. 反编译校验函数，识别 IP/PC-1/PC-2/E/P 表与 16 轮结构，确认 DES 家族。
2. 在 .data 段定位 S 盒表（本案为 8 个 4×16 展开成 256 字节），转储并与标准 DES S 盒逐项 diff，记录被修改的字节。
3. 复刻 .so 的 S 盒查表位序（若其实现与标准不同），或用标准位序 + 修正后的表重新生成映射。
4. 确认 key（本案用户名 `@dm1n234` → 8 字节）与密文块（4×64 bit），写脚本解密。
5. 验证输出为可打印口令/flag；若失败，检查密钥奇偶位、位序（MSB/LSB）、块字节序（本案 `.to_bytes(8,'little')`）。

## PoC

```python
# 仅示意结构与关键调用；S_box 为从 .so 抽取的 8×4×16 表（此处省略展开）
class DES:
    def __init__(self, key: int):
        self.key = bin(key)[2:].rjust(64, "0")
        self.subkeys = []
    # keyGen / Initial_permutation / Expand / P_permutation / S_transformation ...
    # S_transformation 按 .so 的位提取方式查自定义 S_box（非标准 DES 分组）

des = DES(key=0x3433326e316d6440)   # "@dm1n234" 小端
des.keyGen()
enc = [0x8EA98C42FC03526E, 0xC242087EC46018B2, 0x79485D6700011437, 0x572FAC9E15AF400]
for i in enc:
    print(des.decrypt(i).to_bytes(8, "little").decode(), end="")
print()
# 93b4001b2418fd2398ab73e51fc44968
```

## 变体与关联

- 魔改点变体：只改 S 盒、改 PC 表、改轮数、每轮密钥加位置不同；用"标准实现 + 单点替换"逐项试错，或直接从反编译逻辑翻译成脚本。
- 识别辅助：DES 常量表（IP 与 IP^-1 互为逆、PC-1 56 位）可强指纹；`code-analysis-reverse-des-3des-identification-decrypt` 覆盖标准 DES/3DES 的识别与解密。
- 关联：魔改 AES 的同类逆向见 [[ctf-reverse-custom-aes-sbox-shiftrows-c2-traffic-decrypt]]；本案后续还用 `MD5(username||password)` 的前后半段作 DES key/IV 解 Dashboard 数据，属同一"自建密码学"套路。
- 局限：若 .so 的实现把 S 盒索引位序也整体打乱，需按反编译逻辑逐位复刻，工作量大于单纯换表。

## 检测与防御

- 检测（CTF/逆向）：so 中出现 64 项置换表、256 字节 S 盒与 16 轮 Feistel；标准 DES 解密失败但结构匹配。
- 防御（软件保护）：不要自创密码学（魔改 S 盒不等于安全）；需要保护校验逻辑时使用成熟密码库 + 密钥白盒/服务端校验；敏感口令不要用可离线解密的固定 key。
