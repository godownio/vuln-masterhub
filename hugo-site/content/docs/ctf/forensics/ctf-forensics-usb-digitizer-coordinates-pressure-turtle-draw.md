---
id: ctf-forensics-usb-digitizer-coordinates-pressure-turtle-draw
title: USB 数位板（digitizer）流量还原手绘图案：usbdata 中 x/y 各为 2 字节小端坐标 + 压力字节，按压力阈值用 turtle 控制抬笔/落笔重绘出隐藏 flag
type: scenario
domain: ctf
path: ctf/forensics
technique: usb-hid-digitizer-xy-pressure-turtle-draw
tags:
- ctf
- forensics
- usb
- hid
- pcap
- digitizer
- coordinates
- turtle
- tshark
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1398
  verified_at: '2026-12-19T23:04:32+08:00'
  notes: 已对照原文及 img/01 手绘图案核对：usbdata 10 字节报告中 bytes[2:4] 小端 x、bytes[4:6] y、byte7 压力、press>2 落笔、跳过前 3000 条、turtle setpos(x/20-500,-y/20) 均与原文脚本一致；已修正卡内 PoC 中 strip 后仍判 len==30 导致永不命中的小错（改为去换行后 len==29），同步 staging 草稿。
url: /docs/ctf/forensics/ctf-forensics-usb-digitizer-coordinates-pressure-turtle-draw/
draft: false
kb_aliases:
- USB 数位板流量画图
- usbdata 坐标压力字节
- 手写板流量还原
- turtle 重绘 USB 流量
- usb hid digitizer draw
---

## 一句话结论

题目给一个 USB 流量包，`tshark` 导出 `usbdata` 后看到固定 10 字节的 HID 报告（如 `02:e1:76:2b:e5:13:54:02:1a:00`）：其中第 3、4 字节是 2 字节小端的 x 坐标，第 5、6 字节是 y 坐标，第 8 字节是笔压力/接触值——这是数位板（绘图板）的输入报告。解析坐标按比例送进 `turtle`，用压力字节决定落笔（pendown）或抬笔（penup），重绘轨迹就能读出写出来的 flag（手写字符图案）。

## 原理

- USB HID 数位板（digitizer/touchpad）报告格式通常包含：report id、x/y 绝对坐标（2 字节小端或 4 字节）、contact/pressure/tip switch 等。通过观察哪些字节变化幅度大（x/y 低字节、高字节变化大）可猜出坐标字段。
- 本篇样本每行 10 字节 `02 e1 | 76 2b | e5 13 | 54 | 02 | 1a 00`：bytes[2:4] 为 x（`0x2b76`），bytes[4:6] 为 y（`0x13e5`），bytes[7] 为压力（`0x02`）；其余为 report id/固定字段。
- 只有坐标而没有笔是否接触，会把悬停移动也画出来导致乱；遍历剩余候选字节逐个试验，发现倒数第三字节（byte7）与轨迹形状相关——压力>阈值时才落笔。由于坐标范围大，`turtle` 用 `setpos(x/20-500, -y/20)` 缩放，y 取负因为屏幕坐标向下。
- 开头几千条通常是开机/初始化噪声（无意义轨迹），可跳过（脚本 `i > 3000`）。随后按顺序画点连成线就得到手写 flag。

## 触发条件

- 题目提供 USB pcap（或 HID 数据流），`tshark -r x.pcap -T fields -e usb.data` 可提取本流量；报告长度固定（如 10 字节）。
- 数据中两个坐标字段有明显连续变化；设备是 digitizer/tablet/mouse 类（有绝对坐标或相对位移）；存在表示接触/压力/tip 的字段。
- 得到的是轨迹型隐藏信息（手写文字/图案）。

## 利用步骤

1. `tshark -r usb.pcap -T fields -e usb.data > usbdata.txt`（或提取 usbhid.data）并按设备地址/长度筛选报告。
2. 观察前几行确定报告长度与带分隔的线格式（如 `02:e1:76:2b:e5:13:54:02:1a:00`，10 字节 = 29 字符，原文按含换行的 30 字符过滤）。
3. 取字节 2、3 为 x 小端（`x = a0 + a1*256`），字节 4、5 为 y；逐个查看剩余字节，找出随接触变化的压力字节（本篇为 byte7，取线串下标 `[21:23]`）。
4. 写 turtle/PIL 脚本：按 x/20-500、-y/20 映射坐标；压力 > 2 时 `pendown` 否则 `penup`；跳过前 3000 条预热数据，尝试阈值取最佳。
5. 运行脚本观察画出的图案，读出手写 flag。

## PoC

```python
import turtle as t

t.screensize(2400, 2400)
t.setup(1.0, 1.0, 0, 0)
lines = open('usbdata.txt')
for i, line in enumerate(lines, 1):
    line = line.rstrip('\r\n')
    if len(line) == 29 and i > 3000:                 # "02:e1:76:2b:e5:13:54:02:1a:00" 共 29 字符（去换行后）
        x = int(line[6:8], 16) + int(line[9:11], 16) * 256    # 小端 2 字节 x
        y = int(line[12:14], 16) + int(line[15:17], 16) * 256  # 小端 2 字节 y
        press = int(line[21:23], 16)                  # 压力/接触字节（倒数第三个字节）
        if x and y:
            t.setpos(x / 20 - 500, -y / 20)
            if press > 2:
                t.pendown()
            else:
                t.penup()
t.done()
```

## 变体与关联

- 关联：[[ctf-forensics-usb-hid-keyboard-reference-mapping]]（USB HID 键盘流量映射，同一「usbdata 报告→HID 字段」路线）；[[ctf-forensics-tspl-printer-usb-capture-bar-bitmap-reconstruct]]（USB 打印流量位图重建的另一种“画出来”）；[[ctf-forensics-openigtlink-position-trajectory-pixel-font]] 与 [[ctf-forensics-coordinate-points-replot-qr-image]]（坐标序列重绘成图）。
- 变体：报告若用 4 字节坐标/相对位移（鼠标报告），要先累加位移再画；有些设备带 tip switch 位（bit field）而非压力字节。
- 变体：压力字节不确定时，把每个候选字节都当接触位分别画一张对比；阈值/缩放比例可试多个；也可靠颜色区分不同压力。
- 边界：报告里多个 device 混在一起时，先按 device address/endpoint 分组；轮询间隔造成的重复点可去重。

## 检测与防御

- 分析方：遇到“USB 流量 + 一堆固定长度十六进制报告”先数报告长度、找变化字段；有绝对坐标字段就画图，笔/接触字段靠试；先剔除预热噪声和悬停点。
- 防护方（出题/取证）：HID 数据可含任意坐标与压力序列，USB 键盘/数位板流量都可能夹带隐藏信息；敏感环境对 USB HID 设备做白名单/审计。
- 检测特征：USB pcap 中某端点周期性 8/10 字节 IN 事务；坐标字节按时间单调成笔画状；存在与坐标异步的接触位。
