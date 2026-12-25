---
id: ctf-misc-byte-reversed-zip-text-restore
title: 整文件字节逆序伪装：十六进制文本以反序 ZIP 魔数（4B 50/KP）结尾，按 2 字符分组反转还原压缩包
type: scenario
domain: ctf
path: ctf/misc
technique: byte-reversed-file-restore-zip
tags:
- ctf
- misc
- forensics
- byte-reversal
- zip
- file-carving
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1158
  verified_at: '2026-12-13T13:16:35+08:00'
  notes: 已对照原文全文与13张图片核对；图片01 JPEG尾部Rar!签名、02反转hex以4b50结尾、03脚本还原输出504b0304开头zip、04-06备注6A33673478352E396F->j3g4x5.9o与Base58/Base64得flag，均与卡片一致；MT19937/ASPack脱壳+SMC/单字节XOR/RAR分离已验证卡覆盖
url: /docs/ctf/misc/ctf-misc-byte-reversed-zip-text-restore/
draft: false
kb_aliases:
- 字节反转文件
- 逆序 ZIP
- KP 魔数
- 50 4B 反序
- 反转 hex 还原压缩包
---

# 一句话结论

当题目给出的“十六进制文本”其实是一个被整文件字节逆序的压缩包时，ZIP 魔数 `50 4B 03 04` 会以 `4B 50 03 04` 的形式出现在错误的一端（EOCD 的 `50 4B 05 06` 反序为 `06 05 4B 50`）；把十六进制串按每 2 字符分组后整体反转、再转回二进制，即可还原可解压的 ZIP。

# 原理

- **整文件逆序**：出题脚本把归档的字节序列整体 `reverse()` 后写成十六进制文本，所有字节顺序颠倒，但每个字节内部的十六进制表示不变（如 `0x50` 仍是 `50`）。因此按 2 个十六进制字符为一组、反转组的顺序，恰好恢复原始字节流。
- **识别特征**：正常 ZIP 以 `50 4B 03 04` 开头（`PK\x03\x04`）、以 `50 4B 05 06`（EOCD）结尾；逆序后文件开头变成 EOCD 的反序 `06 05 4B 50`、结尾变成 `4B 50 03 04`（即 `KP`）。看到 hex 文本里 `4B 50`、`KP` 出现在末尾/开头、或解压工具报“找不到 EOCD”时，优先怀疑字节逆序。
- **与伪加密的区别**：伪加密是 ZIP 头部 general purpose bit flag 被置位（`50 4B 03 04` 结构完好），只需改标志位；字节逆序是整个文件结构错位，必须先整体反转才能进入下一步分析。
- **链式利用**：还原出的 ZIP 往往还带密码或下一层线索（本例密码藏在图片文件属性的“备注”字段，为十六进制串 `6A33673478352E396F` → `j3g4x5.9o`；解压后内容再经 Base58、Base64 解码得 flag）。
- **为什么成立**：字节序变换是可逆的确定性操作；只要出题人未做压缩/加密之外的信息破坏，反转即可完整还原归档。

# 触发条件

- 题目给的文本/文件内容是十六进制串或二进制块，但魔数呈反序（ZIP 的 `4B 50`、RAR 的 `!raR` 等）。
- 上游线索（图片尾部附加归档、binwalk 提示）表明其中应含压缩包，但直接还原无法打开。
- 反转后长度不变、结构自洽（首部出现 `50 4B 03 04`）。

# 利用步骤

1. 先用 010/binwalk/foremost 确认图片等载体尾部是否附加归档，按偏移分离出内层文件。
2. 检查内层内容：若是十六进制文本，确认开头/结尾是否出现反序魔数（`06 05 4B 50`、`4B 50 03 04`）。
3. 按 2 字符分组反转后转二进制保存为 `.zip`；用 `unzip -l`/010 验证 EOCD 结构。
4. 若提示需要密码，转向元数据/属性/注释等线索（本例为文件属性“备注”的十六进制转 ASCII）。
5. 解压后按提示继续 Base58/Base64/XOR 等下一层解码。

# PoC

```python
s = open('reversed.txt').read().strip()          # 十六进制文本
pairs = [s[i:i+2] for i in range(0, len(s), 2)]
fixed = ''.join(reversed(pairs))                  # 整文件字节逆序还原
open('restored.zip', 'wb').write(bytes.fromhex(fixed))
# 验证：restored.zip 以 50 4B 03 04 开头
```

```text
# 识别示例：逆序后的结尾片段
... 00 63 00 09 00 14 04 03 4B 50    -> 反转后开头为 50 4B 03 04 14 00 ...
```

# 变体与关联

- **变体**：按字节反转之外的“行反转”“按块反转”“奇偶位分离”也会破坏结构；先确认反转粒度（2 hex 字符 = 1 字节）再操作。
- **其他格式**：RAR（`Rar!\x1a\x07`）、PNG（`89 50 4E 47`）、7z（`37 7A BC AF`）等都可以用同样方式识别反序魔数。
- **关联**：[[ctf-misc-image-appended-zip-pseudo-encryption-nested-pcz]]（图片尾附加 ZIP 与伪加密修复）、[[ctf-misc-multi-file-byte-interleave-zip-crc32-preimage-password]]（另一种字节级重排）、[[ctf-misc-mtime-last-three-digits-ascii]]（元数据字段作为密码线索的同族思路）。
- **边界**：若出题人反转后又做了压缩/加密/截断，单靠反转不能还原；需结合长度、CRC 与已知明文推断。

# 检测与防御

- **CTF 认知**：十六进制文本、结构报错但熵高的“压缩包”优先检查魔数是否反序；不要只按伪加密处理。
- **取证侧**：文件型题目先做 `file`/binwalk/魔数扫描，记录正序与反序签名；对“属性/备注/时间戳”等元数据字段做十六进制与 ASCII 双视角检查。
