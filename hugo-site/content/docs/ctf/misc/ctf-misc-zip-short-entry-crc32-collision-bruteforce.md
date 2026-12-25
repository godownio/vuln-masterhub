---
id: ctf-misc-zip-short-entry-crc32-collision-bruteforce
title: 加密 ZIP 短条目明文恢复：已知长度与 CRC32 时用 crc32 碰撞脚本（扩充特殊字符集）暴力还原内容
type: scenario
domain: ctf
path: ctf/misc
technique: zip-short-entry-crc32-collision-bruteforce
tags:
- ctf
- misc
- zip
- crc32
- collision
- bruteforce
- zipcrypto
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1366
  verified_at: '2026-12-18T15:50:20+08:00'
  notes: 已对照原文与图 17-19 核对：加密 ZIP 4 个条目各 6 字节（图 18 显示 f.txt 大小 6）、由文件头/中央目录明文的 CRC32 与压缩前大小恢复明文；用 crc32.py 碰撞脚本需把特殊字符 @! *&%$# 等补进 permitted_characters（图 19 红线标出），碰撞结果 cr4ck_/crc32_/_is_s0_/e4sy_ 与原文一致；6 字节时枚举前 2 字符并线性解出末 4 字节的机制描述与 CRC32 GF(2) 线性性质一致。dedup --force 复核：与既有 ctf-misc-crc32-four-byte-preimage-gf2-linear 同为 ZIP 条目 CRC32 原像但触发条件（6 字节可打印 + 字符集扩充 + 碰撞脚本）与 PoC 不同，与 interleave/zip2john/bkcrack 等仅 related，dedup_review 理由成立，保留。无来源 URL/作者字段，无题目名，domain=ctf 与 path 首段一致。未实际运行脚本复现。
url: /docs/ctf/misc/ctf-misc-zip-short-entry-crc32-collision-bruteforce/
draft: false
kb_aliases:
- crc32.py 碰撞
- CRC32 碰撞恢复明文
- ZIP 短条目 CRC32 爆破
- permitted_characters 扩充特殊字符
- 6 字节 CRC32 原像
---

## 一句话结论

加密 ZIP 的每个条目在本地头/中央目录里都带明文 CRC32 与压缩前大小：当条目内容很短（如 6 字节）且内容是可打印字符时，不必破解 ZipCrypto 密码，直接用 CRC32 碰撞脚本按字符集暴力枚举前缀、对剩余 4 字节做线性求解，即可由已知 CRC32 还原出明文；脚本默认字符集往往缺特殊字符，需要把 `@! *&%$#` 等补进 `permitted_characters` 才能命中。

## 原理

- ZIP 条目即使加密，其 CRC32 与原始大小仍以明文存在文件头/中央目录中，可随手拿到目标 CRC + 长度。
- CRC32 是 GF(2) 上的线性映射：固定长度时，末尾 4 字节对最终 CRC 的贡献可逆。于是只需暴力枚举前面 n-4 字节（长度 6 就是枚举 2 个字符，约 字符集大小² 次），余下 4 字节可由目标 CRC 线性解出，计算量很小。
- 内容限定为可打印字符时，字符集要尽量完整：常见 `crc32.py`（GitHub CRC32 碰撞脚本）默认 `permitted_characters` 只含大小写字母数字下划线，遇到含特殊符号的答案（如 `@! *&%$#`）就搜不出——手工把它们加进字符集即可。
- 多个条目各自还原后按文件名/顺序拼接，即得到下一层密码（例：4 个 6 字节条目 → `cr4ck_` `crc32_` `_is_s0_` `e4sy_`）。

## 触发条件

- 拿到一个（伪）加密 ZIP，条目内容很短（本例 6 字节，压缩前大小字段可见），CRC32 已知；
- 内容被出题人限制为可打印字符/特定字符集，可据此设置 `permitted_characters`；
- 条目数不多且长度短，枚举前缀 + 求解 4 字节的复杂度可接受。

## 利用步骤

1. 从 ZIP 头/中央目录读各条目的 CRC32 与压缩前大小（如 6）。
2. 取 GitHub 的 crc32 碰撞脚本（如 `crc32.py`），把 `permitted_characters` 扩到预期字符集：字母数字 `_` 之外补 `@! *&%$#` 等。
3. 用条目大小 6 与 CRC32 运行脚本：枚举前 2 字符，解出后 4 字节；得到如 `cr4ck_`、`crc32_`、`_is_s0_`、`e4sy_`。
4. 对每个条目重复，按文件名（f/l/a/g.txt）顺序拼接得答案/口令。

## PoC

```python
permitted_characters = set(map(ord, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_@! *&%$#'))
# 用长度(6) + 目标 CRC32 调 CRC32 碰撞脚本：枚举前缀、对末 4 字节线性求解
```

```text
# 原文碰撞结果（4 个 6 字节条目拼接）
cr4ck_ + crc32_ + _is_s0_ + e4sy_
```

## 变体与关联

- 变体：条目恰好 4 字节时可跳过暴力，直接用 GF(2) 线性矩阵求逆（见 CRC32 四字节原像卡）。
- 变体：更长内容靠可打印约束仍可用「枚举前缀 + 解末 4 字节」。
- 关联：ZIP 混淆字符手工重建（本场景前置，先修出可读 ZIP）、CRC32 四字节原像、ZIP 伪加密/头部修复。
- 边界：内容非可打印或字符集没含全（缺特殊符号）会搜不到；CRC32 参数不同（非标准多项式）需调整。

## 检测与防御

- 取证/破解类技巧：说明 ZIP 的 CRC32 是明文元数据，短口令/短内容条目即便加密也不保密；敏感内容应使用带认证的加密（AES）或更长随机内容。
