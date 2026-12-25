---
id: defense-forensics-lockcrypt-ransomware-stream-key-gf2-linear-recovery-decrypt
title: LockCrypt（EncryptServer2018）勒索软件自定义 XOR/ROL 流式加密的已知明文解密：逆字节序+ROR5 归一化后按 25000 字节循环流密钥 XOR，再建 200000×200000 GF(2) 稀疏矩阵（SageMath solve_right）还原原始密钥解前 1MB
type: scenario
domain: defense
path: defense/forensics
technique: lockcrypt-ransomware-custom-xor-rol-stream-key-gf2-linear-recovery-decrypt
tags:
- ransomware
- lockcrypt
- forensics
- decryption
- key-recovery
- known-plaintext
- xor
- rol
- gf2
- sage
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1447
  verified_at: '2026-12-21T01:24:36+08:00'
  notes: 已对照原文 encrypt/encrypt_file/recover_stream_key/decrypt/k_for_i/gen_equations/SageMath 代码与图 07-08 归一化位图核对一致；verify 时补回 recover_stream_key 的 idx%4 裁剪分支，并移除触发条件中的工具来源机构名
url: /docs/defense/forensics/defense-forensics-lockcrypt-ransomware-stream-key-gf2-linear-recovery-decrypt/
draft: false
kb_aliases:
- LockCrypt
- EncryptServer2018
- LockCrypt 解密
- LockCrypt stream key
- k_for_i
- recover_stream_key
- 勒索软件 流密钥 已知明文
- GF(2) 稀疏矩阵 勒索密钥
---

## 一句话结论

LockCrypt（a.k.a. EncryptServer2018）旧版对文件「第 4 字节起的前 1MB」用自制循环密钥流加密：phase 1 每步按 4 字节 dword 与 25000 字节密钥循环 XOR 且步进 2 字节（重叠），phase 2 对每个 dword 做 `rol 5` → XOR 密钥 dword → 字节序交换。把密文 dword 反字节序并 `ror 5`「归一化」后，整体等价于长度 25000 字节的循环流加密；用 ≥25010 字节已知明文/密文对即可恢复 stream key（`recover_stream_key`），再由 `stream_key[i] = key[k1]^key[k2]^key[k3]`（`k_for_i(i)` 给出三个下标）构造 200000×200000 的 GF(2) 稀疏矩阵，SageMath `A.solve_right(Y)` 解出 25000 字节原始密钥，之后用 `decrypt/decrypt_file` 还原文件（前 4 字节与 1MB 之后本来未加密）。

## 原理

- **加密范围**：`encrypt_file(key, file)` 保留前 4 字节不动；加密 `0x100000-4` 字节（第一个 1MB 去掉前 4 字节）；其余原样不动。`len(key) == 25000`。
- **phase 1**：`for _ in xrange(0, size&(~0x3), 2)` —— 取下一个密钥 dword（`itertools.cycle(key)` 每 4 字节一组）与下一个数据 dword 做 XOR 写回，然后 `seek(-2)` 回退 2 字节（迭代重叠）；等价于长度 12500 字节的循环。
- **phase 2**：`for i in xrange(0, size&(~0x3), 4)` —— 读数据 dword `d`，`e = rol(d,5,32) ^ k`，再按大端 `struct.pack(">I", e)` 写回（字节序交换）。
- **等价流加密**：把 phase 2 的位移/字节序撤销（取密文 dword 按 `>I` 解、`ror 5`）后，phase 1+2 可视为用 25000 字节循环密钥的流加密；除边界外每个明文位与 3 个密钥位 XOR（原文用 8 张 P/K 位图 01-08 说明：加 phase 1 的 2、3、4 轮后叠加位，再经 phase 2 的 ROL 与 XOR）。
- **恢复 stream key**：`recover_stream_key(plain, enc, idx)` 用已知明文/密文（同长度、前 4 字节相同）从 idx（对明文/密文 index-4 之后的对齐位置）开始：读明文 dword `p`、读密文 dword 按 `>I` 解并 `ror 5` 得 `e`，`k = p ^ e`，拼出 25000 字节 stream key；要求 `len(plain) >= 4 + idx + 25000`。边界：原始文件第 4:6 字节只与 2 个 key 位 XOR，要用 idx=0 的 stream key，其余字节用 idx>=2；文件长度 ≠ 2 (mod 4) 时尾部 1-2 字节只与 1 个 key 位 XOR，需恢复原始 key 后才能处理；要解密任意长度文件和文件名，必须还原 original key 而不只是 stream key。
- **恢复 original key**：`k_for_i(i)`（`key_bitlen=25000*8`）为 stream_key 的第 i 位给出 original key 的 3 个位下标（`i_dword=i>>5`、`i_offset=i%32`；`k0=(i_dword<<6)+i_offset`，`k1=k0-16`（offset<16）或 `k0+16`，`k2=(i_dword<<5)+((i_offset+5)%32)`，对 `key_bitlen` 取模）→ `stream_key[i] == key[k1]^key[k2]^key[k3]`。
- **线性求解**：`gen_equations(idx)` 生成 200000 行的方程列表（每行 3 个 1，其余 0）→ 200000×200000 稀疏矩阵 `A`（GF(2)），`Y = vector(GF(2), 200000, stream_key_bits)`，`X = A.solve_right(Y)` → `bits2str` 得 25000 字节原始密钥（普通电脑用 SageMath 约 20 分钟到数小时）。
- **为什么能解**：作者用了自制弱加密（非 Windows API/AES 等标准算法）；按原文说法若用标准 Windows API 加密，现有硬件解密需数十亿年。

## 触发条件

- 加密文件来自 LockCrypt/EncryptServer2018 旧版（自制加密）；变种已改用更强加密，不适用。
- 能拿到与加密文件同源、至少 25010 字节的已知明文（如同版本勒索软件在实验机加密某已知文件后的原文，或内容可预期的文件；原文建议装同版本勒索软件后比较加密 DLL 与原始文件大小）。
- 可用 python 2.7 脚本（公开的 recover_stream_key.py / decryptor.py 脚本）与 SageMath。
- 能接受 SageMath 线性求解的耗时（20 分钟起）。

## 利用步骤

1. 恢复至少 25010 字节的未加密原文（或同版本样本在实验机加密的原文）。
2. 安装 python 2.7，用 `recover_stream_key.py` 从已知明文/密文恢复 idx>=2 的 stream key（已知明文多时建议 idx=25000）。
3. 装 SageMath，在 Jupyter Notebook 里跑 `k_for_i` / `gen_equations` / 稀疏矩阵 `A.solve_right(Y)` 还原 original key（写 key.bin）。
4. 用 `decryptor.py` + 该 key 解密文件（`decrypt_file`：只处理 4:0x100000 区间，其余保持原样）。

## PoC

```python
def encrypt(key, plain):
    size = len(plain)-2
    enc = io.BytesIO(plain)
    # phase 1：k^d，步进 2 字节（重叠，周期 12500）
    key_cyclic = grouper(itertools.cycle(key), 4)
    for _ in xrange(0, size&(~0x3), 2):
        k = struct.unpack("<I", "".join(key_cyclic.next()))[0]
        d = struct.unpack("<I", enc.read(4))[0]
        enc.seek(-4, os.SEEK_CUR); enc.write(struct.pack("<I", k ^ d)); enc.seek(-2, os.SEEK_CUR)
    # phase 2：rol5 ^ k，字节序交换
    enc.seek(0, os.SEEK_SET); key_cyclic = grouper(itertools.cycle(key), 4)
    for i in xrange(0, size&(~0x3), 4):
        k = struct.unpack("<I", "".join(key_cyclic.next()))[0]
        d = struct.unpack("<I", enc.read(4))[0]
        e = rol(d, 5, 32) ^ k
        enc.seek(-4, os.SEEK_CUR); enc.write(struct.pack(">I", e))
    return enc.getvalue()

def encrypt_file(key, file):          # 前 4 字节不动；只加密第一个 1MB 的 4:0x100000
    file.seek(4); plain = file.read(0x100000 - 4)
    file.seek(4); file.write(encrypt(key, plain))
```

```python
def recover_stream_key(plain, enc, idx):   # idx：已知明文里 25000 窗口的起点（减 4）
    key_len = 25000
    assert len(plain) == len(enc) and len(plain) >= 4 + idx + key_len
    plain = io.BytesIO(plain); enc = io.BytesIO(enc)
    assert plain.read(4) == enc.read(4)
    plain.seek(idx & (~3), os.SEEK_CUR); enc.seek(idx & (~3), os.SEEK_CUR)
    stream_key = io.BytesIO()
    for i in xrange(0, key_len + (idx % 4), 4):
        p = struct.unpack("<I", plain.read(4))[0]
        e = struct.unpack(">I", enc.read(4))[0]      # 反字节序
        e = ror(e, 5, 32)                             # ror 5 归一化
        k = struct.pack("<I", p ^ e)
        if i == 0:
            stream_key.write(k[idx % 4:])             # 首 dword 按 idx%4 裁掉前导字节
        elif i < key_len:
            stream_key.write(k)
        else:                                         # i == key_len
            stream_key.write(k[:-idx % 4])
    return stream_key.getvalue()   # 25000 字节
```

```python
key_bitlen = 25000*8
def k_for_i(i):
    i_dword = i >> 5; i_offset = i % 32
    i = i + key_bitlen
    k = [(i_dword << 6) + i_offset]
    k.append(k[0] - 16 if i_offset < 16 else k[0] + 16)
    k.append((i_dword << 5) + ((i_offset + 5) % 32))
    return [x % key_bitlen for x in k if x >= 0]   # stream_key[i] == key[k0]^key[k1]^key[k2]
```

```python
# SageMath：stream_key_idx 是你恢复 stream key 用的 idx（如 25000）
Y = vector(GF(2), 200000, stream_key_bits)
A = matrix(GF(2), 200000, sparse=True)
for i, A_i_j in enumerate(gen_equations(stream_key_idx)):
    for j in A_i_j: A[i, j] = 1
X = A.solve_right(Y)            # 200000 位 → 25000 字节 original key
```

```python
def decrypt(stream_key, enc):
    size = len(enc) - 2
    plain = io.BytesIO(enc); stream_key_cyclic = grouper(itertools.cycle(stream_key), 4)
    for i in xrange(0, size&(~0x3), 4):
        sk = struct.unpack("<I", "".join(stream_key_cyclic.next()))[0]
        e = struct.unpack(">I", plain.read(4))[0]
        e = ror(e, 5, 32)
        p = struct.pack("<I", e ^ sk)
        plain.seek(-4, os.SEEK_CUR); plain.write(p)
    return plain.getvalue()     # 配合 decrypt_file：只处理 4:0x100000
```

## 变体与关联

- 同类「已知明文/弱密钥恢复」：[[defense-forensics-bianlian-ransomware-hardcoded-aes-cbc-offset-decrypt]]、[[defense-forensics-homuwitch-pbkdf2-aes-cbc-deflate-decrypt]]、[[code-analysis-reverse-windows-lockyou-c2-rsa-key-aes-iv-prefix-decrypt]]。
- 同类 GF(2) 线性求解：crypto/ctf 里的稀疏矩阵解法（[[ctf-misc-multi-channel-invisible-unicode-gf2-sparse-matrix]] 等）。
- 边界：仅旧版自定义加密可解；变种更强加密不适用；恢复 original key 需较长已知明文与 SageMath 求解时间。

## 检测与防御

- 检测：文件前 4 字节保留、之后 1MB 内呈高熵、1MB 后明文不变且追加勒索后缀 → LockCrypt 特征。
- 防御：离线/异地备份；保管好已知明文样本；及时更新防勒索与终端检测。
