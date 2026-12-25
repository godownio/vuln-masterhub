---
id: ctf-reverse-intel-pt-tnt-packet-branch-simulation-sideband-thread-reorder
title: Intel PT 轨迹逆向：simple-pt fastdecode 解 packet 取 TNT（taken/not-taken）位串模拟 JCC 还原循环生成字符；多线程时按 perf.sideband 线程切换顺序重排
type: scenario
domain: ctf
path: ctf/reverse
technique: intel-pt-tnt-packet-jcc-simulation-sideband-thread-reorder
tags:
- ctf
- reverse
- intel-pt
- hardware-tracing
- tnt
- simple-pt
- sideband
- perf
- branch-simulation
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1391
  verified_at: '2026-12-19T18:49:44+08:00'
  notes: 已对照原文核对：simple-pt fastdecode 解 packet 取 TNT 位串、三重 while(next(tnt)) 模拟 JCC 并标注 0x40080F/0x400800/0x4007F6、第二份按 perf.sideband 0x218+0x38*i 取 id1 与 0x1460 起取 id3 后 flag+=s[id3.index(i)] 重排，原文脚本逻辑一致（TNT 长串与具体字符为实例数据，卡中未抄录属正常）。dedup 仅 new/related 无重复。
url: /docs/ctf/reverse/ctf-reverse-intel-pt-tnt-packet-branch-simulation-sideband-thread-reorder/
draft: false
kb_aliases:
- Intel PT 轨迹逆向
- TNT 包模拟 JCC
- simple-pt fastdecode
- PT packet 解 flag
- perf sideband 线程切换重排
- 硬件跟踪分支模拟
---

## 一句话结论

题目给的是 Intel Processor Trace（PT）packet 文件（perf 采集）时：用 simple-pt 的 `fastdecode` 解析 packet，对照程序反汇编找到生成字符的循环对应的条件跳转，把 TNT（Taken/Not-Taken）位串按顺序喂给 JCC 模拟代码（原文三重循环 `while(next(tnt))…`）逐位还原出字符；若 TNT 来自多线程，再用 `perf.sideband` 的线程上下文切换记录给字符重排顺序。

## 原理

- Intel PT 是 CPU 硬件跟踪：不记录完整指令流，而是记录控制流包（TNT 包记录条件分支的 taken/not-taken 位串等），结合被测程序二进制与起始地址即可重建执行路径。
- 原文做法：`fastdecode`（simple-pt）解 packet；在 pt 程序里找到循环代码对应的 TNT 指令，“提取数据模拟 JCC”。
- 第一份数据的循环结构（python 注释给出对应反汇编地址）：

```python
while next(tnt):          # .text:0040080F  jl  short loc_4007D8   外循环
    i = 0x20
    while next(tnt):      # .text:00400800  jle short loc_4007E1   中循环
        if next(tnt):     # .text:004007F6  jz  short loc_400804   if 分支
            flag += chr(i)
            break
        i += 1
print(flag)
```

  即按三层 JCC 逐位消费 TNT：外层 taken 才进；中层 taken 进；紧接的一位为 taken 走 if 分支（记录 `chr(i)` 并 break），not-taken 则 `i += 1`。跑完 TNT 位串就得到字符序列。
- 第二份数据：先按 packet 顺序解出的字符属于不同线程（原文得到一串乱序字符），用 `perf.sideband` 文件的线程上下文切换记录恢复线程顺序：读 `0x218 + 0x38*i` 处的 4 字节 id 列表 `id1`，再从 `0x1460` 起按 4 字节步进收集“首次出现的线程 id”序列 `id3`，`flag += s[id3.index(i)]` 重排即得正确 flag。

## 触发条件

- 给出 Intel PT 采集文件（packet 文件 / perf.data + sideband）并能拿到对应被测程序二进制。
- 能用 simple-pt 等工具解码；被测程序控制流与输入（flag 字符）相关，且分支模式可区分。
- 多线程场景需要 perf.sideband 等辅助信息确定线程归属。

## 利用步骤

1. `fastdecode` 解 packet 文件；对照反汇编找与字符生成相关的循环/JCC（原文地址 0x4007F6 / 0x400800 / 0x40080F）。
2. 提取该循环对应的 TNT 位串，转成 `T`/`N` 序列。
3. 用与程序一致的循环逻辑消费位串（原文 python）还原字符。
4. 若字符乱序（多线程）：按上述偏移从 `perf.sideband` 取 `id1` 与 `id3`，按 `id3.index(i)` 重排。

## PoC

```python
# 1) TNT 位串模拟 JCC
tnt = iter(map(lambda x: x == "T", s))    # s: 提取出的 TNT 位串
flag = ""
while next(tnt):                 # .text:0040080F  jl  short loc_4007D8
    i = 0x20
    while next(tnt):             # .text:00400800  jle short loc_4007E1
        if next(tnt):            # .text:004007F6  jz  short loc_400804
            flag += chr(i)
            break
        i += 1
print(flag)
```

```python
# 2) 多线程：按 perf.sideband 的线程切换顺序重排
from struct import unpack
data = open("perf.sideband", "rb").read()

id1 = []
for i in range(38):
    j = 0x218 + 0x38 * i
    id1.append(unpack("<I", data[j + 8:j + 8 + 4])[0])

id3 = []
l = 0
for i in range(0x1460, len(data) - len(data) % 4, 4):
    v = unpack("<I", data[i:i+4])[0]
    if l != v and v in id1:
        l = v
        id3.append(v)

flag = ""
for i in id1:
    j = id3.index(i)
    flag += s[j]          # s: 按 packet 顺序解出的乱序字符
print(flag)
```

## 变体与关联

- 没有 PT 文件、只有分支计数/覆盖率日志时，同样可用“位串模拟 JCC”的消费方式（只需分支取样）。
- 工具换成 libipt/intel-pt-decoder、perf script 等解析出的 TNT 位串同理；sideband 偏移量按 perf 版本/格式变化，需按实际文件结构调整。
- 相关：`[[ctf-reverse-llvm-obfuscated-per-char-cubic-equation-bruteforce]]` 等其它“从程序行为反推 flag 生成逻辑”的逆向题卡。

## 检测与防御

- 对出题：避免把能直接反映输入的分支模式暴露给 PT（data-dependent branching）；或在 flag 生成中打乱线程/加噪声。
- 对抗侧：PT 文件与二进制要保护好（泄露即等于执行轨迹泄露）；perf 权限收紧（perf_event_paranoid）、PT 能力仅限特权用户。
