---
id: ctf-reverse-unknown-packed-binary-edge-dot-struct-inference-plot
title: 无格式二进制顶点/边结构推断：按重复 ID 字符串与长度字段解析 packed 结构，matplotlib 绘制图形还原 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: unknown-packed-binary-edge-dot-struct-inference-plot
tags:
- ctf
- reverse
- binary
- struct
- hexdump
- graph
- matplotlib
- flag-recovery
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1155
  verified_at: '2026-12-13T12:43:42+08:00'
  notes: 已对照原文与图31-37核对：Edge/Dot 重复字符串与长度字段驱动 packed 结构解析、边为端点索引、点为坐标、matplotlib 绘图结果呈现图形，均与原文一致；未复测。
url: /docs/ctf/reverse/ctf-reverse-unknown-packed-binary-edge-dot-struct-inference-plot/
draft: false
kb_aliases:
- 无格式 bin 结构推断
- Edge/Dot packed 结构
- 顶点边索引绘图
- matplotlib 还原图形
- 二进制结构硬猜
---

## 一句话结论

只给一个无格式 `.bin` 时，可从十六进制中的重复 ASCII 标识（如 `Edge #N`、`Dot #N`）及其前的长度字段推断出 packed 结构：点记录含 x、y 坐标，边记录含两个端点索引，二者都以"固定头 + 4 字节字符串长度 + 字符串 + 对齐填充"排列；按此解析出 120 个点与边的索引关系，用 matplotlib 逐边连线并翻转 y 轴，即可把数据还原成可读的图形 flag。

## 原理

- **结构边界的锚点**：hexdump 中可见大量 `Edge #...`、`Dot #...` 字符串，字符串前 4 字节是它的长度（如 `09 00 00 00`），再往前是固定大小的记录头；记录之间按 4 字节对齐补零/填充（长度 9 补 3、8 补 4、7 补 1……），据此可以稳定地逐条向后解析。
- **字段语义推断**：点记录头里有两组 4 字节值，量级与图形坐标一致且成对变化，判为 x、y；边记录头里有两组 4 字节值且都 ≤ 点数（示例 120，即 0x78），判为这条边两个端点的索引；其余字段（如很大的 4 字节数、常量 4/1）对还原图形无用，可忽略。
- **索引方向**：点列表的存储顺序可能与边索引方向相反（原文解析后需用 `120 - idx` 反查），且最后两个点的顺序需要交换；这属于数据排布的细节，可通过绘图结果是否连续来校准。
- **视觉还原**：把每条边的两个端点坐标作为线段画出（`plt.plot`），叠加所有点（`plt.scatter`），再把 y 轴翻转（数据坐标系常见左上原点），线段组合即呈现 flag 文字/图案。
- **为什么可行**：该格式本质是图形/地图数据的序列化，语义字段（坐标、端点索引）在数值范围与重复模式上有强特征；即使没有格式文档，也可用“长度字段驱动的定长记录 + 值域约束”硬解析。

## 触发条件

- 拿到二进制数据文件，且其包含可识别的重复 ASCII 标识与长度字段。
- 坐标/索引字段值域与记录数量一致（如边索引不超过点数），可用于验证字段猜测。
- 环境有 matplotlib（或同类绘图库）可做可视化。

## 利用步骤

1. hexdump/010 Editor 观察文件，记录重复字符串（`Edge #N`、`Dot #N`）及其前 4 字节长度、记录间的填充规律。
2. 写脚本按“记录头大小 + 4 字节长度 + 字符串 + 对齐填充”循环解析，记录每条 Edge/Dot 的字段；对首尾特殊记录单独处理长度差异。
3. 统计点数量与边索引最大值，确认边字段是端点编号；把点的两组 4 字节字段当 x/y。
4. 处理索引方向/最后两点顺序等排布差异（可用 `总点数 - idx` 或交换末两项），按边表绘制线段并 scatter 全部点，翻转 y 轴。
5. 观察图形得到 flag；必要时调整缩放、线宽、坐标轴范围。

## PoC

```python
import struct
import matplotlib.pyplot as plt

def u32(b, o): return struct.unpack_from("<I", b, o)[0]

buf = open("data.bin", "rb").read()
# Edge 记录：头 0x14 + 4 字节长度 + 字符串 + 对齐填充
addr, edges = EDGE_BEGIN, []
while addr <= EDGE_END:
    n = u32(buf, addr + 0x14)                 # 字符串长度
    pad = {9: 3, 8: 4, 7: 1}[n]               # 按长度补齐到 4 字节
    edges.append(buf[addr:addr + 0x14 + 4 + n + pad])
    addr += 0x18 + n + pad
# Dot 记录：头 0x10 + 4 字节长度 + 字符串 + 对齐填充
dots = []
while addr <= DOT_END:
    n = u32(buf, addr + 0x10)
    pad = {8: 4, 7: 1, 6: 2}[n]
    dots.append(buf[addr:addr + 0x10 + 4 + n + pad])
    addr += 0x14 + n + pad

points = [(u32(d, 4), u32(d, 8)) for d in dots]
points = points[:-2] + [points[-1], points[-2]]   # 末两点顺序修正
for e in edges:
    p1, p2 = u32(e, 8), u32(e, 12)                # 两端点索引
    a, b = len(points) - p1, len(points) - p2     # 索引方向修正
    plt.plot([points[a][0], points[b][0]], [points[a][1], points[b][1]], "-o")
plt.scatter(*zip(*points))
plt.gca().invert_yaxis()
plt.show()
```

（偏移、填充表、索引修正是结构示意，需按目标文件实际布局调整；原文用该脚本成功绘出 flag。）

## 变体与关联

- 变体：字符串换成对象名/类型名，长度字段变成 2 字节或 varint，需按实际对齐规律调整步长。
- 变体：边索引可能 0 基/1 基混用，或使用相对索引；结合坐标范围与绘图连续性判断。
- 变体：也可对解析出的点/边数据做图算法（欧拉路径、最短路）而非直接绘图，参考 [[ctf-reverse-euler-path-dfs-graph-constraints]]。
- 关联：[[ctf-reverse-embedded-game-validator-pipe-snake-path-solve]]（图形化数据结构驱动的校验题）、[[ctf-reverse-bitmask-target-table-position-recovery]]（按位图/位置表还原数据）。

## 检测与防御

- 本题型面向 CTF/数据恢复；防御角度：自定义序列化格式应附魔数/版本/校验和，避免仅靠结构猜测即可重建语义；敏感数据不应以明文坐标/索引形式打包在客户端。
- 检测：二进制中出现成对的坐标量级字段与不超过点数的小整数索引、重复字符串+对齐填充模式，可作为“图形数据包”的识别特征。
