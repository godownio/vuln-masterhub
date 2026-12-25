---
id: ctf-misc-pattern-password-split-zip-concat-cloacked-pixel
title: 规律口令批量解压分片 zip 并按名序拼接还原 PNG，再用 cloacked-pixel LSB 隐写字典爆破口令取 flag
type: scenario
domain: ctf
path: ctf/misc
technique: pattern-password-split-zip-concat-cloacked-pixel
tags:
- ctf
- misc
- zip
- aes
- password-pattern
- concat
- stego
- lsb
- cloacked-pixel
- bruteforce
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1103
  verified_at: '2026-12-13T02:12:27+08:00'
  notes: 已对照原文与图片20-24核对：182个编号zip、口令1{i:04d}、pyzipper AESZipFile批量解压、saa起按s+双字母字典序拼接还原576x1024 PNG、PuzzleSolver cloacked-pixel口令654321解出flag，均与截图一致；卡片无比赛名；PoC未在本机执行
url: /docs/ctf/misc/ctf-misc-pattern-password-split-zip-concat-cloacked-pixel/
draft: false
kb_aliases:
- 分片压缩包拼接
- 口令规律 1xxxx
- pyzipper AESZipFile
- s+字母 分片拼接
- cloacked-pixel
- LSB AES 隐写口令爆破
- PuzzleSolver
---

## 一句话结论

附件是大量以序号命名、口令按 `1<四位序号>` 规律生成的分片 zip（本例 `1.zip`..`182.zip`，口令 `1{i:04d}`）：用 `pyzipper.AESZipFile` 逐个解密解压，得到以 `saa/sab/...` 命名的 PNG 分片，按“s + 两个字母”的字典序把所有分片依次拼接即可还原完整图片；对还原出的图片用 cloacked-pixel（LSB + AES 隐写）提取，口令未知时先用字典/暴力跑出弱口令（本例 654321），再解出隐藏 flag。

## 原理

- **口令规律利用**：压缩包按序号命名且口令模式简单（固定前缀 + 序号补零）时，不必爆破每个包，脚本按序号生成口令即可批量解密；本例口令 `1` + 四位数字，`1.zip` 对应 `10001`。
- **为什么用 pyzipper**：WinZip AES 加密（method 99）不被 Python 标准库 `zipfile` 支持，`pyzipper.AESZipFile` 才能解密 `setpassword()` 后的 AES 包；普通 ZipCrypto 则两者都行。
- **分片与拼接顺序**：每个 zip 里是一个约 5KB 的小文件，文件名 `saa、sab、…、saz、sba…` 是“前缀 + 两个字母”的固定枚举，恰好给出原始文件的字节顺序；按该字典序 `open(...,'ab').write()` 拼接即还原载体（本例为 576×1024 PNG），顺序错一位图片即损坏。
- **cloacked-pixel 隐写**：该方案把载荷（通常是 AES 加密后的数据）写入图片 LSB；提取需要正确口令解出载荷，口令弱时可用字典/暴力枚举（工具内置，本例从词表跑出 `654321`），解出后按载荷格式/flag 特征校验。
- **为什么要先还原载体**：分片包只是把一张完整的隐写图片拆散；所有分片、口令规律、拼接顺序都服务于“得到那张做过 LSB 隐写的原图”这一中间目标。

## 触发条件

- 附件由大量小编号压缩包/分片组成，命名有规律（序号、字母序列等），且 zip 使用 AES 或 ZipCrypto 加密。
- 口令可由命名规律/提示推导，或已知部分口令后可按模式生成。
- 拼接规则（文件名顺序）可从命名或少量样本推断；拼接结果有明确文件头（PNG/ZIP 等）可验证。
- 载体图片存在 LSB 隐写（cloacked-pixel 类），口令较弱可被字典命中。
- 仅用于 CTF/授权分析。

## 利用步骤

1. 列出分片包，观察命名与样本内容，猜测口令模式（本例 `1.zip` → `10001`，即 `1{i:04d}`）。
2. 用 `pyzipper.AESZipFile` 逐个 `setpassword(...).extractall(...)`，失败记录并按邻近序号修正模式。
3. 收集解出的分片文件，按其命名序列（`saa..szz`）排序，以追加方式拼接为 `1.png`；用 PNG 魔数与图片尺寸校验。
4. 对还原出的图片运行 cloacked-pixel 类检测/提取：先确认存在 LSB 隐写，再用字典或暴力枚举口令（词表、数字空间）。
5. 用命中口令解出载荷，按 flag 格式读取；失败时检查拼接顺序/分片完整性并重试。

## PoC

```python
import os, pyzipper

folder = "split"; out = "."
for i in range(1, 183):
    pwd = f"1{i:04d}".encode()
    with pyzipper.AESZipFile(os.path.join(folder, f"{i}.zip")) as zf:
        zf.setpassword(pwd)
        zf.extractall(out)

# 按 s + 两个字母 的字典序拼接分片，还原载体图片
names = [f"s{chr(97+i)}{chr(97+j)}" for i in range(26) for j in range(26)]
with open("1.png", "wb") as f:
    for n in names:
        if os.path.exists(n):
            f.write(open(n, "rb").read())
```

```text
# 之后用 cloacked-pixel 实现（或内置该算法的工具）对 1.png 做提取：
# 口令未知时用字典/数字空间爆破（本例口令 654321），解出隐藏内容。
```

说明：原文用 PuzzleSolver-Pro 的 BruteForcelmage/cloacked-pixel 功能完成第 4-5 步；口令与分片顺序均来自题面规律。PoC 未在本机执行。

## 变体与关联

- **分片形态变体**：分片也可以是 tar/rar、图片帧、文本片段；拼接顺序可能按帧号、时间戳或内容中的序号，需先用魔数/格式校验。
- **口令来源变体**：口令可由文件名、图片属性、EXIF、上一阶段解密结果给出；AES 包需要 pyzipper/7z，ZipCrypto 包可用标准库。
- **隐写方案变体**：LSB + AES 之外还有 cloacked-pixel 的同类实现、stegsolve/zsteg 可先做通道/位面排查；口令弱时字典攻击成功率取决于词表。
- **关联**：批量多帧二维码 + 拼接见 [[ctf-misc-gif-frames-qr-batch-scan-base64-join]]；LSB+AES 的另一种构造（时间戳密钥）见 [[ctf-forensics-lsb-watermark-timestamp-aesctr-permutation]]；ZipCrypto 已知明文攻击见 [[ctf-forensics-snow-whitespace-binwalk-known-plaintext-zip]]。

## 检测与防御

- 逆向解题侧：先做“包数量/命名/大小/魔数”清点，能推导口令规律就不要逐个爆破；拼接后用文件头与解析器验证，避免在错误载体上做隐写分析。
- 防御/出题视角：分片与口令规律只能提高解题成本，不能作为真实加密；敏感数据不要用弱口令 + 客户端可推导规则保护；隐写载荷应使用强口令并校验完整性。
