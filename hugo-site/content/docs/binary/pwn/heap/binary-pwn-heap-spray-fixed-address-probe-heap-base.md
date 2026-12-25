---
id: binary-pwn-heap-spray-fixed-address-probe-heap-base
title: 32 位 glibc 堆题无泄露绕过 PIE：超大堆喷覆盖固定地址，用自减探针反推 heap 基址
type: scenario
domain: binary
path: binary/pwn/heap
technique: heap-spray-fixed-address-probe-heap-base
tags:
- pwn
- heap
- glibc
- heap-spray
- pie-bypass
- heap-leak
- i386
- self-referential-address
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1222
  verified_at: '2026-12-14T06:07:20+08:00'
  notes: 已对照原文全文与 exp 核对；固定地址探针、0x20008 回溯逻辑与 exp 一致；未在本机复跑
url: /docs/binary/pwn/heap/binary-pwn-heap-spray-fixed-address-probe-heap-base/
draft: false
kb_aliases:
- 堆喷绕过 PIE
- 固定地址堆喷
- 0x58585858 探针
- 无泄露 heap 基址
- 自减探针定位堆地址
- heap spray heap base
---

## 一句话结论

32 位 glibc 堆题在 PIE 开启、输入零截断导致拿不到任何堆/libc 地址时，可以先申请几十 MB 的大堆把堆映射撑进固定的高位段（如 0x58xx），用重复填充字节（'X'=0x58）让堆内容与选定地址自洽（0x58585858 处的 dword 也是 0x58585858），再用程序自带的「对指针指向的 dword 减一」原语在固定地址打标记，遍历输出找到标记落在哪个 chunk 的哪个偏移，反推 chunk 数据起点并按固定块间距回溯到 heap 起始。

## 原理

- 32 位 Linux 进程的堆通常紧跟在 PIE 主程序映射之后，地址随机化范围很窄。示例环境 vmmap：主程序 0x5658e000–0x56593000，heap 从 0x5811c000 起，堆地址集中在 0x56xx–0x58xx。
- 申请足够大的内存（参考 exp 一次申请 0x10 个 0x20000 块并重复 0x10 轮，约 32 MB；概念上也可以申请数百 MB），堆向高地址扩展，使选定的固定地址（0x58585858）必然落在已映射且已被程序数据填充的堆区间内。
- 用 'X'（ASCII 0x58）填充所有堆块后，堆中每个 dword 都是 0x58585858。选 0x58585858 作探针地址，是因为“该地址处的值”与“该地址本身”相等：把可控指针 v2 设为 0x58585858，既不会解引用无效地址，读出的 dword 又非零。
- 程序提供 `--*(DWORD*)v2` 原语：它把 0x58585858 减成 0x58585857，即把该地址处的填充字节 'X' 改成 'W'。
- 输出接口按索引打印 note 内容（%s）。找到含 'W' 的 note 和 'W' 在其中的偏移 off，则 chunk 数据起点 = 0x58585858 - off。
- 同一批 chunk 按固定大小连续分配，单个大块内 16 个 chunk 的先后顺序随机，但每个大块的总跨度固定（示例 stride 0x20008）。从命中的 chunk 所在块向前按固定跨度逐块探测，即可算出第一次分配的 chunk 起点（heap 基址）。参考 exp 用“再喷一层 0x1000 块并把探针值改成 magic-0x20008*count”的方式确认前一块，从而绕开块内随机顺序。
- 为什么成立：不需要猜堆地址，而是用“固定地址一定被大堆覆盖”把未知地址问题转成“在已知地址打标记并回读”的定位问题；指针值、填充值、探针地址三者自洽，是整条链能稳定命中的关键。

## 触发条件

- 32 位 Linux glibc 程序，PIE 开启，堆地址集中在 0x56xx–0x58xx 的窄区间；
- 无堆地址泄露（输入以 0x00 结尾、输出用 %s/strlen 截断等）；
- 存在可控指针 + 对指针目标 dword 自减（或等价的“写一个可回读的小变化”）原语；
- 能申请足够大的内存覆盖固定地址，且堆填充内容可控或已知；
- 有输出接口能把被标记的 chunk 内容读回。

## 利用步骤

1. 确认 32 位 + PIE + 无泄露；用调试器 vmmap 观察堆区间，选一个必被大堆覆盖、且与填充值自洽的固定地址（填充 'X' 时选 0x58585858）。
2. 先申请大批同尺寸块并用 'X' 填满，释放后再申请同样一批，使可控指针/残留字段能取到固定地址值；也可利用“不写入函数指针”的分支，让 chunk 尾部残留 0x58585858。
3. 触发自减：0x58585858 → 0x58585857（'W'）。
4. 遍历 show 所有 note，记录 'W' 所在 index 与行内偏移 off；chunk 数据起点 = 0x58585858 - off。
5. 依据分配 stride 与每块 chunk 数，从命中块向前逐块探测/回溯，得到第一次分配的起点（heap 基址）。
6. 用 heap 基址定位后续要伪造/引用的 chunk，转入 libc 泄露（见关联卡）。

## PoC

```python
MAGIC = 0x58585858                 # 'X' * 4，地址与内容自洽
# 1) 大堆喷：0x20000 大小的块，每块 0x10 个，多轮 Create 覆盖 32MB+
for _ in range(0x10):
    malloc(0x20000, [['X' * (0x20000 - 1), 1] for _ in range(0x10)])
delete()
for _ in range(0x10):
    malloc(0x20000, [['X' * (0x20000 - 1), 1] for _ in range(0x10)])
# 2) 让 0xf0/0xa0 块尾部残留 MAGIC（type 0 不写函数指针，读到上一轮填充值）
malloc(0x1000, [['X' * (0x1000 - 1), 1] for _ in range(0x10)])
delete()
malloc(0xf0, [['X' * (0xf0 - 1), 0] for _ in range(0x10)])
# 3) 自减探针：*(DWORD*)0x58585858 非零，MAGIC -> MAGIC-1
callfuc(0x100)
# 4) 找到 'W' 的位置反推 chunk 数据起点
index, off = find_marker('W')      # 遍历 show(0, 0x100) 的输出
chunk_data = MAGIC - off
# 5) 按 stride 0x20008 与每块 0x10 个 chunk 向前回溯，得到 heap_start
```

说明：尺寸、stride 与地址来自 32 位示例环境（libc-2.23）的参考 exp；不同程序需按实际分配大小与输出格式调整。

## 变体与关联

- 填充字节可换成任意“地址可映射且 dword 与地址相等”的值，关键是固定地址 = 填充 dword，使指针值自洽；示例用 'X'=0x58 对应 0x58585858。
- 若程序没有自减原语，可寻找任意“对固定地址写一个可观测小变化”的原语（置位、清零、异或、加一），再用输出回读。
- 关联：[[binary-pwn-heap-decrement-null-byte-main-arena-libc-leak]]（拿到 heap 后同一条链上的 libc 泄露）；[[binary-pwn-stack-tls-ssl-struct-overwrite-32bit-pie-heap-spray]]（同样利用 32 位地址空间窄、按页喷满固定地址，但目标是放置伪造结构体而非反推 heap 基址）；[[binary-pwn-heap-menu-negative-index-show-leak]]、[[binary-pwn-heap-metadata-array-offbyone-chunkptr-low-byte-heap-leak]]（其它 heap 泄露路线）。
- 边界：64 位程序或堆随机化范围更大时固定地址不可预测；无法申请大内存、堆上限受限、填充值不固定或没有输出回读时失效。

## 检测与防御

- 防御：堆地址随机化之外，避免给用户“可控指针 + 对目标自减/写”的组合原语；对 chunk 尾部残留数据做初始化；限制单次运行可申请的堆总量与分配次数；输出接口按实际写入长度而非 %s 输出，减少地址泄露面。
- 检测：程序出现超大块（数十 MB 以上）的连续分配；请求序列中出现大量相同尺寸分配/释放的“喷”模式；对固定高位地址（如 0x58585858）附近内存的异常写；堆上出现自指 dword 或 'X' 填充标记。
- 审计：搜索把 chunk 尾部/残留字段当指针解引用的代码路径，以及 `--*(DWORD*)ptr` 一类可被输入控制目标的递减写。
