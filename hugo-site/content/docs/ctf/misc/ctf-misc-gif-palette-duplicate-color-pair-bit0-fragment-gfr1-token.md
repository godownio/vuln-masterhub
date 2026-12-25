---
id: ctf-misc-gif-palette-duplicate-color-pair-bit0-fragment-gfr1-token
title: GIF 隐写：33 帧里 3 个 16×16 小帧（帧 8/17/25）的调色板含重复色对，取像素索引 bit0 按 MSB 打包 → 32 字节 GFR1 分片（magic|frag_idx|total|len|载荷|4 字节尾校验）→ 拼 session_token → sha256 前 16 位即审计链 session_tag
type: scenario
domain: ctf
path: ctf/misc
technique: gif-palette-duplicate-color-pair-bit0-fragment-token
tags:
- ctf
- misc
- gif
- stego
- palette
- bit0
- fragment
- token
cve: []
severity: medium
confidence: high
status: draft
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/ctf/misc/ctf-misc-gif-palette-duplicate-color-pair-bit0-fragment-gfr1-token/
draft: false
kb_aliases:
- GIF 调色板重复色对 隐写
- GIF 像素索引 bit0 打包
- GFR1 分片 token
- GIF 16x16 小帧 隐写
- session_token sha256 前16位 session_tag
- GIF 帧序 8 17 25
---

## 一句话结论

33 帧的 GIF 里 30 帧是 200×200、3 帧只有 16×16（帧序 8、17、25）——有效数据在这三个小帧：它们的调色板存在重复色对，提取像素索引的 bit0 并按 MSB 优先打包，每帧得到 32 字节、均以 `GFR1` 开头的分片（`magic "GFR1"(4) | frag_idx(1) | total(1) | len(1) | 载荷(len) | 4 字节尾校验`）；按 frag_idx 拼接得到 `session_token`，对其 SHA-256 取十六进制摘要前 16 个字符正好等于 WAL 审计链 a 链的 `session_tag`，把 GIF 与数据库、抓包三源串成同一会话。

## 原理

- **帧尺寸异常是入口**：GIF89a 共 33 帧，其中 30 帧为 200×200，另外 3 帧只有 16×16（帧序 8、17、25）；小帧不承载正常画面，是隐写载体。
- **调色板重复色对**：这三个小帧的调色板存在重复色对（不同索引对应相同颜色），于是像素索引的最低位可以改而不改变视觉颜色——把 1 bit 数据藏在「用哪个索引」里。
- **提取方式**：取像素索引的 bit0，按 MSB 优先打包，每帧得到 32 字节，均以 `GFR1` 开头。
- **GFR1 分片格式**：`magic "GFR1"(4) | frag_idx(1) | total(1) | len(1) | 载荷(len) | 4 字节尾校验`。本题：`frag0 = fc539c616f`（10 字节）、`frag1 = 6924a49e74b`（11 字节）、`frag2 = c5e57ebf88c`（11 字节）；按 frag_idx 拼接得 `session_token = fc539c616f6924a49e74bc5e57ebf88c`。
- **与审计链关联**：`sha256("fc539c616f6924a49e74bc5e57ebf88c")[:16] = 29e1211ef95506a2`，等于 WAL 中 a 链的 `session_tag`；因此可确定 GIF 的 token、WAL 的 a 链和 pcap 中对应数据流属于同一会话，后续解密同时需要这三部分数据。
- **为什么用 session_tag 对 token 哈希**：token 不直接出现在记录里，而是以其 SHA-256 前 16 位作为会话标识，既能把多源数据对上，又不泄露 token 本身。

## 触发条件

- 拿到 GIF 文件（多帧）；帧尺寸/帧数异常（如少量小尺寸帧）是隐写线索。
- 调色板存在重复颜色或索引可编码的冗余（GIF 全局/局部调色板）。
- 有配套的审计记录/抓包可提供 session_tag 等关联字段。

## 利用步骤

1. 用 Pillow/`identify` 列出 GIF 所有帧的尺寸与数量：找出异常小帧（本题 16×16，帧序 8、17、25）。
2. 读取这三个帧的调色板，检查是否存在重复色对（不同索引同色）。
3. 对每个小帧：遍历像素索引取 bit0，按 MSB 优先打包成字节（每帧 32 字节），校验以 `GFR1` 开头。
4. 解析分片：`frag_idx`、`total`、`len`、载荷、4 字节尾校验；按 `frag_idx` 拼接载荷得到 `session_token`。
5. 对 token 做 SHA-256，取十六进制摘要前 16 字符，与 WAL 审计链的 `session_tag` 比对（本题 `29e1211ef95506a2`）。
6. 用 token 与对应链参与后续密钥派生/解密（见关联卡）。

## PoC

```python
from PIL import Image
im = Image.open("pwned_lol.gif")
frames = []
for i in range(getattr(im, "n_frames", 1)):
    im.seek(i)
    frames.append(im.convert("P").copy())
# 1) 找出 16x16 小帧（本题帧序 8、17、25）
small = [(i, f) for i, f in enumerate(frames) if f.size == (16, 16)]
# 2) 取像素索引 bit0，MSB 优先打包
for i, f in small:
    idx = list(f.getdata())
    bits = [b & 1 for b in idx]
    data = bytes(int("".join(map(str, bits[k:k+8])), 2) for k in range(0, len(bits), 8))
    print(i, data[:4], data.hex())   # 应以 b"GFR1" 开头
```

```text
frag0 = fc539c616f   (10)
frag1 = 6924a49e74b  (11)
frag2 = c5e57ebf88c  (11)
session_token = fc539c616f6924a49e74bc5e57ebf88c
sha256(token)[:16] = 29e1211ef95506a2   # = WAL a 链 session_tag
```

## 变体与关联

- **关联**：[[ctf-forensics-sqlite-wal-old-frame-deleted-record-zlib-json-chain]]（WAL 旧 frame 恢复 a 链）、[[ctf-forensics-mcpx-udp-fragment-reassembly-hkdf-shake256-decrypt]]（pcap 重组与 HKDF/SHAKE256 解密）、[[ctf-misc-gif-frame-color-bits-base64-des-key-png]]、[[ctf-misc-gif-frame-duration-ascii-stego]]、[[ctf-misc-gif-reversed-delay-password-frame-pixel-bitstream-zip]]（其他 GIF 帧隐写路线）。
- **变体**：同思路可用于调色板索引 LSB、像素值 LSB、帧延时字段、帧注释扩展块；分片头也可能换成其他 magic。
- **边界**：需要 GIF 有足够冗余（重复色对/未用索引）才能无感改索引；若 GIF 经过重新编码/量化，隐写会丢失；帧序与 0/1 起始要按库实现核对。

## 检测与防御

- **检测**：检查 GIF 帧尺寸/帧数异常、调色板重复色对、索引低位分布；对隐写提取出的分片头（magic）做特征扫描。
- **防御**：对上传的 GIF 重新编码（重排调色板、统一帧尺寸）可破坏此类索引 LSB 隐写；对异常帧尺寸/调色板做告警。
