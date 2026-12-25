---
id: ctf-crypto-custom-block-cipher-roundkey-memory-recovery
title: 自定义分组密码轮密钥内存取证：利用轮密钥递推关系定位任意一轮，反推密钥扩展还原主密钥并解密
type: scenario
domain: ctf
path: ctf/crypto
technique: custom-block-cipher-roundkey-memory-recovery
tags:
- ctf
- crypto
- custom-cipher
- round-key
- key-schedule
- memory-forensics
- pyc
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V867
  verified_at: '2026-11-16T16:31:43+08:00'
  notes: 已对照 9981 SinCipher 段核对：strings 找到 python 3.8.2/类名/JSON、0x19020 处 pyc 魔数 55 0D 0D 0A、dd+uncompyle6、gen_round_key 递推 rk[i][j]=rk[i][j-4]^rk[i][j-1] 与首位 S 盒/轮常数、crack_rk 定位并恢复主密钥后解出 flag 均一致；已修正逆 S 盒公式表述（本质 r_sbox[sbox[i]]=i）。未实际复现
url: /docs/ctf/crypto/ctf-crypto-custom-block-cipher-roundkey-memory-recovery/
draft: false
kb_aliases:
- SinCipher
- 轮密钥递推恢复主密钥
- 内存残留轮密钥
- 自定义 S 盒逆密钥扩展
- pyc 内存取证恢复算法
---

## 一句话结论

面对自定义分组密码，若加密脚本（pyc）残留了 IV 与密文、但主密钥是错的或未知，可从内存镜像中按轮密钥的递推关系（`rk[i] = rk[i-4] ^ rk[i-1]`，每轮首位再经 S 盒/轮常数变换）定位任意完整轮密钥，逆向密钥扩展反推出主密钥，再补出解密算法解密密文。

## 原理

- **算法来源恢复**：内存镜像里 `strings` 可找到 Python 版本、类名/方法名（如 `SinCipher.gen_round_key`、`sub_trans`、`sbox_trans`）和一段包含 `iv`/`cipher` 的 JSON；按 pyc 魔数（如 3.8 的 `55 0D 0D 0A`）与版本结构定位偏移，`dd` 切出 pyc 后用 uncompyle6 反编译得到加密实现（含 S 盒、轮常数、密钥扩展）。
- **为什么能从轮密钥恢复主密钥**：这类分组密码的密钥扩展通常是可逆的递推：对大多数位置，后一轮密钥字是“前 4 位异或前 1 位”；每轮首位还会经过 S 盒与轮常数变换。只要在内存里找到连续的、满足该关系的若干密钥字，就能确定它们属于哪一轮，然后按递推式逐轮回推，直到恢复初始轮密钥，再与固定参数（FK）异或得到原始主密钥。
- **定位技巧**：内存是连续的字节流，先用递推关系 `x[i] == x[i-4] ^ x[i-1]` 截取满足条件的尾部；继续向前找第一个不满足该关系的位置，用“S 盒变换 + 轮常数”验证它是第几轮的首位，从而得到一轮完整的 4 个密钥字与该轮编号。
- **为什么需要逆 S 盒**：回推每轮首位时要撤销 S 盒变换，因此先根据加密脚本里的 S 盒生成逆 S 盒（本质即 `r_sbox[sbox[i]] = i`；原文写法是按高/低半字节拆分：`raw=(sbox[i]&0xf0)>>4; rol=sbox[i]&0xf; r_sbox[raw*16+rol]=i`）。
- **解密实现**：拿到主密钥后，按反编译出的加密流程编写对应的解密（逆轮密钥顺序、逆 S 盒、逆线性变换），即可解密 JSON 中的 `cipher`。

## 触发条件

- 能获得内存镜像/进程 dump（或其它包含密钥扩展中间值的残留数据）。
- 加密实现可从 pyc/二进制恢复，密钥扩展是可逆递推结构。
- 密文与 IV 已知（如随请求返回）。
- 主密钥未知或硬编码错误；轮密钥在内存中有连续残留。

## 利用步骤

1. `strings -8 memdump` 找 Python 版本、类名、JSON（iv/cipher）等线索；`binwalk` 无结果时按版本魔数在 010 Editor 中定位 pyc 起始偏移。
2. `dd if=memdump of=tmp1.pyc bs=<偏移> skip=1` 切出 pyc，`uncompyle6 tmp1.pyc > tmp.py` 还原加密脚本。
3. 分析 S 盒、轮常数与 `gen_round_key` 的递推关系，生成逆 S 盒。
4. 在内存中按字节/32 位字读取，利用 `x[i]==x[i-4]^x[i-1]` 截取候选段，再用 S 盒变换定位完整轮密钥与轮号。
5. 反推密钥扩展得到主密钥，写解密算法解密密文，得到明文/flag。

## PoC

从内存中恢复轮密钥并反推主密钥（示例逻辑，依赖反编译出的 SinCipher 类常量）：

```python
def find_key_first(x):
    for i in range(len(x) - 1, 3, -1):
        if x[i] == x[i - 4] ^ x[i - 1]:
            return x[:i + 1]

def find_round(x):
    for i in range(len(x) - 1, 3, -1):
        if x[i] == x[i - 4] ^ x[i - 1]:
            continue
        for j in range(SinCipher.ROUND_COUNT - 1):
            if x[i - 4] == SinCipher.rsbox_trans(x[i - 1] ^ x[i]) ^ SinCipher.ROUND_KEY[j]:
                return j, x[i - 4:i]

def recovery_key(round_key, rnd):
    rnd += 1
    rk = rnd * 4 * [0] + round_key
    for i in range(rnd - 1, 0, -1):
        for j in range(3, -1, -1):
            rk[i * 4 + j] = (rk[(i + 1) * 4 + j] ^ rk[(i + 1) * 4 + j - 1]) & 0xffffffff
            if j == 0:
                rk[i * 4 + j] = (SinCipher.rsbox_trans(rk[i * 4 + j]) ^ SinCipher.ROUND_KEY[i - 1]) & 0xffffffff
    rk0 = tuple(map(lambda x, y: (x ^ y) & 0xffffffff, rk[4:8], SinCipher.FK))
    return SinCipher.sin_i2b(rk0)
```

恢复主密钥后，按反编译出的加密流程编写对应解密（逆轮密钥顺序、逆 S 盒、逆线性变换），读取 JSON 中的 `iv` 与 `cipher` 解出明文。

## 变体与关联

- **同类自定义算法逆向**：SM4 变体/S-box 魔改的 native 实现见 [[ctf-reverse-custom-sm4-24round-native-so-decrypt]]；AES 变体轮密钥泄露见 [[ctf-reverse-aes128-aux-table-roundkey-recovery]]、[[ctf-crypto-tweakable-aes-round-constant-cancel-key-recovery]]。
- **内存取证入口**：从进程内存提取加密算法残留与密钥的思路可复用于任何“算法可逆、密钥扩展中间值残留”的场景；定位 pyc 的方法也可先 `strings` 找版本再用魔数搜索。
- **边界**：轮密钥不连续、只残留部分轮或密钥扩展不可逆时，需结合明文/密文关系做代数求解；主密钥直接可用时无需本流程。

## 检测与防御

- **防御**：密钥只保存在受保护内存（安全区/Keystore），避免轮密钥明文停留在可 dump 的堆/栈；主密钥使用强随机而非硬编码示例值。
- **检测**：监控对进程内存的读取（ptrace、/proc/pid/mem、coredump）与异常调试；对硬编码密钥/示例密钥的代码做安全审计。
- **取证**：事件响应时按字符串特征与版本魔数快速定位 pyc/算法残留，优先从内存中恢复密钥扩展中间值。
