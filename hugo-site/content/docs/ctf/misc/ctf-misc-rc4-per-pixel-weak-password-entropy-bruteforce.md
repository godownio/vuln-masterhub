---
id: ctf-misc-rc4-per-pixel-weak-password-entropy-bruteforce
title: RC4 逐像素加密图片 + 弱口令字典爆破：按解密后像素熵值最低选密钥还原明文图
type: scenario
domain: ctf
path: ctf/misc
technique: rc4-per-pixel-weak-password-entropy-bruteforce
tags:
- ctf
- misc
- stego
- rc4
- arc4
- image
- bruteforce
- entropy
- weak-password
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1028
  verified_at: '2026-12-10T06:31:10+08:00'
  notes: 已对照原文核对：加密脚本逐像素 ARC4 加密 RGB 三字节、密钥为弱口令 password、按解密整图字节熵最低选密钥（原文“爆破熵值最低的就是正确的”）与第二步解密脚本一致，解密图 flag 片段 flag{...} 与原文一致。与已知明文 PNG 头枚举密钥流的卡判别方式不同，独立成立。未复跑原图。
url: /docs/ctf/misc/ctf-misc-rc4-per-pixel-weak-password-entropy-bruteforce/
draft: false
kb_aliases:
- RC4 像素加密
- ARC4 RGB 逐像素解密
- 熵值爆破弱口令
- Steganography 弱密码
- 图片弱口令字典解密
---

## 一句话结论

题目给出"对每个像素的 RGB 三字节分别做 RC4 加密、密钥为常见弱口令"的脚本与加密图时，无需已知明文：用弱口令字典逐个解密整幅图，统计解密后全部像素字节的熵，熵值最低的密钥就是正确答案——错误密钥解出近似随机字节（熵接近 8 bit/byte），正确密钥解出自然图像（熵明显更低），解密图即显示 `flag{...}` 等下一阶段线索。

## 原理

- 加密脚本对每个像素执行 `rc4_encrypt(bytes([r,g,b]), key)`，即每像素独立 `ARC4.new(key)` 后加密 3 字节；密钥是题面提示的常见弱口令（本案例为 `password`），未知但可枚举。
- RC4 是流密码：密钥错误时密钥流错误，解出的 3 字节与真值无相关性，整图像素字节近似均匀随机分布，熵接近理论上限 8 bit/byte；密钥正确时恢复的是真实图像，自然图像高度局部相关、颜色分布集中，整体字节熵通常只有 5–7.5 bit/byte。
- 因此"熵最低"是一个无需任何明文知识的可靠判别函数；字典里包含正确弱口令时，爆破一遍所有 key 并保留熵最小者即可。
- 每像素独立 `ARC4.new` 还意味着同一密钥流对每个像素重复使用（每像素都从密钥流开头取 3 字节），若已知 PNG 文件头或两像素关系，理论上也可用已知明文/流复用直接恢复密钥流，但字典+熵更省事。
- 解密出的图往往不是终点：本案图中带部分 flag（`flag{...}`），随后还需 `zsteg`/位平面等继续取隐藏数据。

## 触发条件

- 已知或逆向出加密脚本：逐像素 RC4（或类似流密码），密钥为弱口令。
- 题面/附件提示口令是常见弱口令，或能准备常见密码字典（rockyou、top1000 等）。
- 加密图为无损格式（PNG/BMP），解密后可无损重建像素。

## 利用步骤

1. 读脚本确认加密粒度（逐像素 3 字节、每像素独立初始化）与图片尺寸。
2. 准备弱口令字典（题面提示的常见密码，如 `password`、`123456`、`admin` 等）。
3. 对每个候选 key：遍历所有像素解密，拼接全部 RGB 字节，计算字节熵（`-sum(p*log2(p))`）。
4. 记录熵最小的 key 与对应解密图；通常正确密钥的熵会明显低于其余候选（错误密钥都在 8 附近）。
5. 保存解密图为 PNG，查看 flag 片段/后续提示；按题目继续用 `zsteg`、位平面、水印等提取。
6. 若字典不含正确口令，改用已知明文攻击：PNG 文件头前若干像素已知，可反推每像素密钥流。

## PoC

```python
from PIL import Image
from Crypto.Cipher import ARC4
import math

def entropy(data):
    if not data: return 0
    e = 0
    for x in range(256):
        p = data.count(x) / len(data)
        if p: e += -p * math.log2(p)
    return e

enc = Image.open('Steganography_challenges0.3.png').convert('RGB')
w, h = enc.size
best = (1e9, None, None)
for key in open('weak_passwords.txt', encoding='utf-8', errors='ignore'):
    key = key.strip()
    if not key: continue
    out = Image.new('RGB', (w, h))
    buf = bytearray()
    for y in range(h):
        for x in range(w):
            r, g, b = enc.getpixel((x, y))
            d = ARC4.new(key.encode()).decrypt(bytes([r, g, b]))
            out.putpixel((x, y), tuple(d))
            buf.extend(d)
    e = entropy(buf)
    if e < best[0]:
        best = (e, key, out)
        print('new best:', key, round(e, 4))

e, key, img = best
img.save('decrypted_best.png')
print('key =', key, 'entropy =', e)  # key = password
```

## 变体与关联

- 判别函数变体：熵之外也可用文件头校验（解出 `\x89PNG`/`JFIF`）、直方图峰度、相邻像素相关系数、卡方检验；对"仅加密 RGB 不加密 alpha"的题，alpha 可作参照。
- 加密粒度变体：按行/按通道/整图一次 RC4（密钥流不复用）时，字典+熵仍适用；若整图加密且已知 PNG 头，可用前 N 字节恢复密钥流再解密。
- 关联：短密钥 + PNG 头已知明文的 RC4 逆向爆破见 [[ctf-reverse-go-pic-rc4-short-key-png-header-bruteforce]]（无字典、按密钥空间枚举）；文档/图片多阶段静态隐写套路见 [[ctf-misc-mtime-ordered-filename-base64-fragments]]（不同题，仅示例 CTF 流程）。
- 局限：字典必须包含正确口令；图像本身高噪声/加密后仍保留了统计特性时熵判别可能失效。

## 检测与防御

- 检测（CTF/业务）：密文图像字节熵≈8 且逐像素独立加密特征；口令字典命中时明文图统计特性突变。
- 防御（真实业务）：不要用弱口令做图像加密；使用带 nonce 的认证加密（AES-GCM/ChaCha20-Poly1305）整图加密，避免流密钥复用；口令用 KDF 派生而非直接当密钥。
