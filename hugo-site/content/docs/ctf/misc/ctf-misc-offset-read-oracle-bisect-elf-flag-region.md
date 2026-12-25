---
id: ctf-misc-offset-read-oracle-bisect-elf-flag-region
title: 任意偏移读 8 字节 oracle + 二分：从 ELF 文件头字段推数据区范围，按 0x60 步长探 +0x20 处 8 字节是否含 \x00 收缩区间，定位含 } 的 flag 块
type: scenario
domain: ctf
path: ctf/misc
technique: offset-read-oracle-binary-search-elf-data-region
tags:
- misc
- oracle
- binary-search
- elf
- offset-read
- remote-interaction
- blind
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1396
  verified_at: '2026-12-19T22:47:40+08:00'
  notes: 已对照原文脚本核对 0x80/0x98 头字段与 0x60 步长二分；原文未解释 528 常数，按公式照做 confidence=medium
url: /docs/ctf/misc/ctf-misc-offset-read-oracle-bisect-elf-flag-region/
draft: false
kb_aliases:
- 偏移读取 oracle 二分
- 任意地址读二分找 flag
- ELF 数据区二分搜索
- 8 字节读 oracle
- 二分法定位 flag
---

## 一句话结论

远程服务只允许"给一个 offset 返回 ELF 该处 8 字节"时，flag 不用逐字节猜：用已知本地 ELF 作参照，先读文件头附近 `0x80`/`0x98` 处的 8 字节算出数据区起点与总长（原文 `data_offset = u64(offset(0x80)) + 528`、`data_size = u64(offset(0x98)) - 528 - 1 + 0x40`、`r = data_size // 0x60`），把数据区按 0x60 步长分块，对中点块读 `+0x20` 处 8 字节，以"是否含 `\x00`"为判据（含则 `r=m`，不含则 `l=m`）二分收缩，直到读到的 8 字节含 `}`——在该块附近，再向前读 `-8/-16/-24/-32` 等相邻偏移拼出完整 flag。

## 原理

- **oracle 形态**：服务端收到 `offset:` 后 `sendline(hex(a))`，返回该偏移处 8 字节（原文十六进制行解码），攻击者不能读全文件。
- **布局推算**：按同构 ELF 的布局，文件 `0x80`、`0x98` 两个 8 字节字段给出数据区偏移与大小；原文用常数 528（0x210）与 `-1+0x40` 修正得到 `data_offset`/`data_size`，再除以块步长 0x60 得搜索上界 `r`。
- **二分判据**：零填充区在 `+0x20` 处 8 字节含 `\x00`，非零数据区（含 flag）不含 `\x00`；每轮读 `data_offset + m*0x60 + 0x20`，含 `\x00` 则 `r=m`，否则 `l=m`；当这 8 字节出现 `}` 即命中 flag 尾部所在块。
- **为什么有效**：每轮区间减半，约 `log2(r)` 次 8 字节读就能在上万块的数据区里定位非零数据尾；flag 以 `}` 结尾，命中块后向相邻 8 字节偏移回溯拼出整串。
- **边界**：判据依赖数据区有长段零填充、flag 位于非零区末端；若 oracle 限速，二分把次数压到对数级。`0x80`/`0x98` 字段与 528 常数含义原文未解释、按公式照做，故 confidence 记 medium。

## 触发条件

- 远程题提供"任意偏移读定长字节"的 oracle；
- 有同构本地文件或可推知头部字段含义；
- flag 混在大段零填充的数据区里/附近；
- oracle 允许约 O(log n) 次查询。

## 利用步骤

1. 封装 `offset(a)`：`recvuntil('offset:')` → `sendline(hex(a))` → 读十六进制行并 `decode('hex')` 得 8 字节。
2. 读 `offset(0x80)`、`offset(0x98)`，按原文公式算 `data_offset`、`data_size`、`r = data_size // 0x60`。
3. 二分：`l = 0; m = (l + r) // 2`；循环读 `offset(data_offset + m*0x60 + 0x20)`，若 `b'\x00' in data` 则 `r = m` 否则 `l = m`，并更新 `m = (l + r) // 2`；当 `b'}' in data` 停。
4. 以命中 m 为中心，读 `data_offset + m*0x60 + 0x20 - 8*k`（k=1..4 或更多，必要时补读 `+8`）拼出完整 flag。

## PoC

```python
from pwn import *
p = remote(host, port)

def offset(a):
    p.recvuntil('offset:')
    p.sendline(hex(a))
    return bytes.fromhex(p.recvline().strip().decode())

data_offset = u64(offset(0x80)) + 528
data_size   = u64(offset(0x98)) - 528 - 1 + 0x40
l, r = 0, data_size // 0x60
m = (l + r) // 2
while True:
    data = offset(data_offset + m * 0x60 + 0x20)
    if b'\x00' in data:
        r = m
    else:
        l = m
    m = (l + r) // 2
    if b'}' in data:
        break
# 再读 m 块周围 -8/-16/-24/-32 等偏移，按存盘顺序拼出完整 flag
```

## 变体与关联

- 同类"二分/区间收缩 + oracle"：[[ctf-misc-prism-shadow-oracle-permutation-search]]；同类任意读 oracle 也可做逐字节验证或前缀判定。
- 变体：判据按 `\x00` 改为字节大小/字符集/校验和；oracle 返回单字节而非 8 字节；数据区不按 0x60 等步长时改为按结构体大小；flag 分散在多块时把命中块前后都扫一遍。

## 检测与防御

- 防御：交互服务不暴露任意偏移读取（只允许业务字段/结构化查询），并对读取次数限速；把敏感数据与随机填充混合破坏零填充结构。
- 分析：遇到"任意偏移读 N 字节"接口，先测本地同构文件求布局，再用二分把查询数压到对数级。
