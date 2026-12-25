---
id: ctf-misc-multi-file-byte-interleave-zip-crc32-preimage-password
title: 多份分片文件按命名线索排序后逐字节交叉拼接还原 ZIP，条目 4 字节 CRC32 原像还原口令
type: scenario
domain: ctf
path: ctf/misc
technique: multi-file-byte-interleave-zip-crc32-preimage-password
tags:
- ctf
- misc
- zip
- file-carving
- interleave
- crc32
- gf2
- password-recovery
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1105
  verified_at: '2026-12-13T02:20:03+08:00'
  notes: 已对照原文全文与15图核对：img09 根器.zip 六个 4 字节 ZipCrypto 条目（眼看喜/耳听怒/鼻嗅爱/舌尝思/身本忧/意见欲）、原文 CRC32-Tools 得 C0M3_4ND_Get_S1X_R00TS!!、逐字节轮转拼接脚本与 50 4b 03 04 校验均与卡一致；CRC32 原像细节引用既有卡，跳过理由成立；无比赛名与来源字段
url: /docs/ctf/misc/ctf-misc-multi-file-byte-interleave-zip-crc32-preimage-password/
draft: false
kb_aliases:
- 逐字节交叉拼接
- 分片文件交错还原
- 字节轮转拼接 zip
- 文件名排序线索
- CRC32 原像口令
- 4 字节 CRC 还原
---

## 一句话结论

附件是若干份大小相近、文件名对应某个已知序列（如作品章节名/编号）的分片文件：按正确顺序把六份文件“逐字节轮转”交叉拼接（第 i 轮依次写各文件第 i 字节），输出即以 `50 4b 03 04` 开头的 ZipCrypto 压缩包；压缩包内每条目只有 4 字节内容且 CRC32 在目录中可见，用 CRC32 在 GF(2) 上的线性原像逐条还原 4 字节，按条目顺序拼接即得下一层压缩包口令。

## 原理

- **分片打散**：把原 ZIP 的字节流按“第 i 字节来自第 i mod N 份文件”的规则拆成 N 份，每份单独看都是无结构的高熵数据；按同样规则轮转写回即可无损还原。文件名的命名线索（系列作品的已知顺序、编号、时间戳）给出拼接顺序；即使不了解命名背景，也可以尝试字节排列——正确的顺序会让输出头部出现 `PK\x03\x04`，序言字符串 `50 4b 03 04 00 0a` 很容易肉眼/脚本识别。
- **为什么按字节轮转**：每份分片第 i 字节来自原始的同一位置附近，轮转顺序正确时所有结构（本地文件头、文件名、压缩数据、中央目录）自然复原；顺序错一位会导致后续所有字节移位，ZIP 结构立即损坏，因此可用 `PK` 签名作为顺序验证。
- **CRC32 线性原像**：ZIP 中央目录会保存每个条目的 CRC32 与原始大小；对固定长度的输入，CRC32 是 GF(2) 上的仿射变换。条目内容恰好 4 字节时，32bit→32bit 的映射可逆，构造 32×32 矩阵求逆即可从 `CRC ^ CRC(0000)` 直接解出这 4 字节，无需 2^32 爆破。
- **密码拼装**：这类题把目标口令切成若干 4 字节短条目（示例 6 个条目各 4 字节），逐条还原后按条目名/编号顺序拼接就是完整口令，用于解压下一层。
- **为什么这样设计**：分片消除文件头特征，逐字节交叉让“按文件拼接”的常规工具失效；CRC32 原像把“口令未知”变成“从目录元数据直接计算”，把 Misc 题从爆破变成线性代数。

## 触发条件

- 多份大小接近的分片文件，单独无意义，命名/序号暗示顺序；
- 任一候选拼接顺序能产出已知文件头（PK/MZ/PNG 等）；
- 还原出的 ZIP 采用 ZipCrypto（目录可见 CRC32 与 4 字节原始大小），条目内容被切成 4 字节块；
- 标准 CRC32 多项式（ZIP/PNG 常用 `0xEDB88320`）。

## 利用步骤

1. 按命名线索列出分片顺序（不知道背景时用第一字节组合穷举/验证）。
2. 逐字节轮转拼接：`for i in range(min_len): out.write(b''.join(f[k][i:i+1] for k in files))`；检查输出开头是否为 `50 4b 03 04`。
3. 用 `zipfile` 读取条目：筛出 `file_size == 4` 的条目，记录 CRC32 与条目名。
4. 对每条 4 字节做 CRC32 GF(2) 原像求解（构造 32 个列向量 `crc(e_j)^crc(0000)`，求逆，得 `m = M^{-1}(crc^const)`），按条目顺序拼接 4 字节结果。
5. 用拼出的口令解压下一层归档，继续后续步骤。

## PoC

```python
import itertools, zlib, zipfile

# 1) 逐字节轮转拼接
files = [open(p, 'rb').read() for p in ordered_paths]
with open('restored.zip', 'wb') as f:
    for i in range(min(map(len, files))):
        f.write(b''.join(part[i:i+1] for part in files))

# 2) 列出发现在目录中的 4 字节条目
zf = zipfile.ZipFile('restored.zip')

# 3) CRC32 四字节原像（GF(2) 矩阵求逆，思路同既有卡）
const = zlib.crc32(b'\x00' * 4) & 0xffffffff
cols = []
for j in range(32):
    msg = (1 << j).to_bytes(4, 'little')
    cols.append((zlib.crc32(msg) & 0xffffffff) ^ const)
# 以 cols 为列构造 32x32 矩阵 M，按目标 crc 求 M^-1 得到 4 字节
# 多条目按名称顺序拼接即为口令
```

```text
校验点：拼接结果开头 50 4b 03 04（本地文件头），结尾 PK\x05\x06（EOCD）；
若头部不对，说明分片顺序或字节轮转方向错误，换顺序/换方向重试。
```

## 变体与关联

- **CRC32 原像细节**：完整矩阵构造与求逆见既有卡 [[ctf-misc-crc32-four-byte-preimage-gf2-linear]]；本卡强调“分片交叉拼接还原归档 + 4 字节条目 CRC 还原口令”的组合。
- **拼接粒度变体**：可按字节、位、半字节、固定块轮转；也可用条带（stripe）方式；分片顺序可由文件时间、文件名、内容首字节或已知作品序列推导。
- **其它分片题**：按序号整文件拼接见 [[ctf-misc-pattern-password-split-zip-concat-cloacked-pixel]]；本卡是跨文件逐字节交错，顺序线索与校验方式不同。
- **边界**：分片长度不等时以最小长度截断；若 ZIP 使用 AES 加密或 CRC 被清零，则 CRC 原像不可用，需换口令爆破/明文攻击（如 bkcrack）。

## 检测与防御

- **识别**：一组等大高熵分片 + 命名暗示顺序；用候选顺序轮转拼接后检查 `PK`/`MZ`/`7z` 等签名字节。
- **分析**：脚本化穷举拼接顺序（N! 过大时用首字节/已知头约束剪枝），并对结果做文件类型识别。
- **防御/取证**：对上传分片做整文件哈希与内容关联分析；打包/重新压缩会破坏该隐写，保留原始附件用于取证。
