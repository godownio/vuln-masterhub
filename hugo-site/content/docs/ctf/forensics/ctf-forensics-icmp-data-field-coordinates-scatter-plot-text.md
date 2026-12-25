---
id: ctf-forensics-icmp-data-field-coordinates-scatter-plot-text
title: ICMP 载荷坐标散点图：tshark -e data 导出 ICMP data 字段的 hex 解码成 (x,y)，直接 scatter 画点读出文字（DBSCAN 脚本只是干扰）
type: scenario
domain: ctf
path: ctf/forensics
technique: icmp-data-field-coordinates-scatter-plot-text
tags:
- forensics
- pcap
- icmp
- tshark
- scatter-plot
- visualization
- ctf
cve: []
severity: low
confidence: low
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1431
  verified_at: '2026-12-20T16:16:05+08:00'
  notes: 已对照原文核对：pcap 附带把文本读成数组喂 DBSCAN 的脚本作干扰、tshark -r ./traffic.pcap -Y 'icmp and ip.src_host==<ip>' -T fields -e data 导出 ICMP data、解码后直接 matplotlib 散点图读字均与原文一致（图 12 为 x 1~7 / y 0~7 的点阵散点图）；原文未给载荷到坐标的具体解码方式，confidence low 合理；未实测。
url: /docs/ctf/forensics/ctf-forensics-icmp-data-field-coordinates-scatter-plot-text/
draft: false
kb_aliases:
- ICMP data 字段坐标
- tshark -e data 提取 ICMP 载荷
- 散点图读字
- ICMP 载荷画图
- DBSCAN 干扰脚本
---

## 一句话结论

题目给一个 pcap 外加一个“把文本读成数组喂给 DBSCAN”的脚本，暗示要找的是数值型数据；strings 看到 ICMP 包 data 字段像是所需数据后，用 `tshark -r traffic.pcap -Y "icmp and ip.src_host==<ip>" -T fields -e data` 导出所有 ICMP 载荷的十六进制并解码成坐标点，模型没有输出就直接用 matplotlib 把点画成散点图，点簇轮廓就是文字。

## 原理

- **ICMP 载荷可藏任意数据**：Echo Request/Reply 的 payload 不被协议语义约束；tshark 的 `-e data` 字段就是 ICMP 数据部分的十六进制表示。
- **DBSCAN 脚本是提示**：脚本把 txt 读成数组做聚类 → 说明待找的数据是二维数值点，而不是文本。
- **散点图即解码**：坐标点按 (x,y) 绘制后，点簇自然拼出字母/数字（本例是短文字）；聚类没输出不代表数据没用——可视化本身就是“读”。
- **过滤源主机**：`-Y "icmp and ip.src_host==<ip>"` 排除无关 ICMP（ping 噪声等），只留承载数据的那些包。

## 触发条件

- pcap 中有大量 ICMP 包，payload 呈数值/坐标形态（hex 解码后像数字对/数组）；
- 题目附带聚类/训练脚本，暗示数值结构；
- 直接 strings/跟踪流看不到明文。

## 利用步骤

1. 观察：`strings traffic.pcap | grep -A2 ...` 或 `tshark -r traffic.pcap -Y icmp -T fields -e data | head`，确认 payload 像坐标数据，记录承载数据的主机 IP。
2. 导出：`tshark -r ./traffic.pcap -Y "icmp and ip.src_host==<ip>" -T fields -e data`，得到每包一行 hex。
3. 解码：`bytes.fromhex(row)`；按数据原格式拆出 (x,y)（可能每包一对，或一包多对、带分隔符）。
4. 可视化：`matplotlib.pyplot.scatter(xs, ys)` 直接出图；若点有簇/标签，按簇着色再读。
5. 读出文字/flag；若顺序相关，可按包序号画矢量路径或分帧。

## PoC

```python
import subprocess
import matplotlib.pyplot as plt

out = subprocess.run(
    ['tshark', '-r', './traffic.pcap',
     '-Y', 'icmp and ip.src_host==192.168.0.17',
     '-T', 'fields', '-e', 'data'],
    capture_output=True, text=True).stdout.split()

pts = []
for row in out:
    raw = bytes.fromhex(row)                 # 一个 ICMP data 字段
    xs, ys = parse_coords(raw)               # 按题目格式拆出坐标
    pts += list(zip(xs, ys))

x, y = zip(*pts)
plt.scatter(x, y, s=8, marker='s')
plt.axis('equal')
plt.show()
```

说明：仅用于授权测试/竞赛环境；`parse_coords` 需按实际载荷格式实现。

## 变体与关联

- 关联 [[ctf-forensics-coordinate-points-replot-qr-image]]：坐标文本用 gnuplot/PIL 重绘出 QR 或图案；本卡的坐标来自 ICMP 载荷且用散点图读字。
- 关联 [[ctf-forensics-icmp-data-length-ascii-base64]]、[[ctf-forensics-icmp-echo-payload-concatenation]]、[[ctf-forensics-icmp-ttl-bit-stego]]：其它 ICMP 隐写信道（长度/拼接/TTL）。
- 变体：坐标也可画成折线（按包序连接）或热力图；点稀疏时放大 marker 或用 ASCII 画布打印。

## 检测与防御

- 出题侧：坐标点用随机顺序+噪声可增加难度；或把坐标压缩加密后再放载荷。
- 分析侧：附带“聚类/训练”脚本是强提示（数据是点的集合）；先 tshark 全量导出再解码可视化，往往比跑脚本更快。
- 取证：ICMP 载荷可任意承载数据，遇到“无明文 pcap”先看 ICMP。
