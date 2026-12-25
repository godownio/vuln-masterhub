---
id: ctf-misc-udlr-direction-string-matplotlib-turtle-plot-flag
title: 方向字符序列（U/D/L/R）画图：把只含 UDLR 的文本按每字符走一格并用 matplotlib/numpy 逐段画线，plt.show() 出图形得 flag
type: scenario
domain: ctf
path: ctf/misc
technique: udlr-direction-string-matplotlib-turtle-plot
tags:
- ctf
- misc
- matplotlib
- numpy
- udlr
- plot
- direction-string
- python
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1413
  verified_at: '2026-12-20T07:53:21+08:00'
  notes: 已对照原文代码核对 UDLR 规则与 2813 字符；原文截图仅展示轨迹图、未给出 flag 文本，卡内已注明。
url: /docs/ctf/misc/ctf-misc-udlr-direction-string-matplotlib-turtle-plot-flag/
draft: false
kb_aliases:
- UDLR 画图
- 方向指令作图
- matplotlib 画 flag
- 字符轨迹绘图
- turtle 方向序列还原
---

## 一句话结论

拿到一份只由 `U`/`D`/`L`/`R` 四个字母组成的长文本时，把它当作画笔方向指令：从 (0,0) 起，`D` 使 y 减 1、`U` 使 y 加 1、`R` 使 x 加 1、`L` 使 x 减 1，每步向上一步终点连一条线段（numpy 生成点列 + matplotlib `plt.plot` 后 `plt.show()`），画出的轨迹图即隐藏图形，从中读出 flag。

## 原理

- **字符即指令**：文本只出现 `U D L R` 四个字母，分别对应上/下/左/右，是典型的「海龟绘图」编码；原文作者据此判断「本题应该是作图」。
- **坐标推进规则（原文代码）**：维护 `xx(xxxx)` 与 `yy(yyyy)` 当前坐标，逐字符遍历：
  - `D`：`yyyy -= 1`，在 `x=xxxx` 处画一条从 y 到 y+1 的竖线段（代码先减 1 再用 `np.linspace(yyyy, yyyy+1, 100)` 画）；
  - `U`：`yyyy += 1`，画 `yyyy-1 → yyyy` 的竖线段；
  - `R`：`xxxx += 1`，画 `xxxx-1 → xxxx` 的横线段；
  - `L`：`xxxx -= 1`，画 `xxxx → xxxx+1` 的横线段。
- **为什么每段要画 100 个点**：matplotlib 的 `plt.plot` 对两个端点直接连线，用 `np.linspace(..., 100)` 插值只是让线段更平滑；实际只画线段本身即可。连续线段拼成完整笔画，`plt.show()` 弹出图形。
- **读取结果**：图形即为隐藏的 flag/字符画（原文称作图后得到 flag；原文截图只展示轨迹图，未把 flag 文本写在文中，取 flag 需以图形内容为准）。图形可能被坐标轴自动缩放压扁，需调整 figsize/坐标范围或去掉坐标轴后再读。
- **数据细节**：原文代码写死 `for i in range(2813)`（文本长 2813 字符），循环逐个字符作画。

## 触发条件

- CTF Misc 题目给出的附件/文档只包含 `U`、`D`、`L`、`R`（或 `W/A/S/D` 等方向字符），长度上千。
- 本机有 Python（原文用 py2.7）与 numpy、matplotlib。
- 需要能弹出或保存图片（无 GUI 时用 `plt.savefig()` 替代 `plt.show()`）。

## 利用步骤

1. 打开附件，确认字符集仅含 `U/D/L/R`，统计长度（原文 2813）。
2. 写 Python 脚本：读入字符串，初始化 `(x, y) = (0, 0)`，按上述规则逐字符推进一步并画线段。
3. `plt.show()` 显示（或 `plt.savefig('out.png')` 保存后看图片）。
4. 若图形被压扁/裁切，调整 `plt.figure(figsize=...)`、`plt.axis('equal')`；若方向镜像，尝试 y 轴翻转。
5. 从轨迹图形读出 flag（或字母串拼接）。

## PoC

按原文精简的等价代码（Python 3，直接用 `plot` 画点列）：

```python
import numpy as np
import matplotlib.pyplot as plt

s = open('dirs.txt').read().strip().upper()  # 只含 U D L R
x = y = 0
xs, ys = [0], [0]
for ch in s:
    if ch == 'D': y -= 1
    elif ch == 'U': y += 1
    elif ch == 'R': x += 1
    elif ch == 'L': x -= 1
    xs.append(x); ys.append(y)

plt.figure(figsize=(12, 4))
plt.plot(xs, ys, linewidth=1)
plt.axis('equal')
plt.show()  # 或 plt.savefig('flag.png')
```

原文 py2.7 代码用 `np.linspace` 为每一步生成 100 个点再 `plt.plot` 画线段（`D` 时 `yyyy-=1; y=np.linspace(yyyy,yyyy+1,100)`，`U/R/L` 同理），要点相同。

## 变体与关联

- 同类「轨迹还原图形」：[[ctf-forensics-usb-digitizer-coordinates-pressure-turtle-draw]]（USB 数字化仪坐标 + 压力阈值用 turtle 重绘）、[[ctf-misc-keyboard-keypath-trace-letter]]（键盘按键路径描字母）。
- 变体字符集：`WASD`（迷宫/走格）、`←↑→↓`、`0/1` 走法；方向含义可能需按图翻转/旋转后确认。
- 变体载体：把方向串藏在文本、音频（原文即是「题目给的文档」）或图片元数据里；也可先做一次解密/去杂再画图。

## 检测与防御

- CTF 解题技巧，无通用防御；出题角度可把方向串做 RLE 压缩、混入噪音字符或改用极坐标以增加难度。
