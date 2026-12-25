---
id: ctf-forensics-tspl-printer-usb-capture-bar-bitmap-reconstruct
title: USB 抓包还原 TSC 标签打印机输出：Wireshark 找超大的 URB_BULK 数据，解析 TSPL 的 BAR x,y,w,h 与 BITMAP x,y,w,h,mode,<hex>，用 PIL 按矩形 + 26×48 位图（每字节按 8 bit 展开、镜像翻转）还原 flag
type: scenario
domain: ctf
path: ctf/forensics
technique: tspl-printer-usb-capture-bar-bitmap-pil-reconstruct
tags:
- ctf
- forensics
- usb
- wireshark
- tspl
- printer
- bar
- bitmap
- pil
- image-reconstruct
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1321
  verified_at: '2026-12-16T13:37:56+08:00'
  notes: 已对照原文与截图核对：Wireshark URB_BULK 大包、TSPL BAR x,y,w,h 与 BITMAP 138,75,26,48,1 的参数、PIL 矩形/26×48 位图 8bit 展开+镜像翻转还原与原文一致；未复测。
url: /docs/ctf/forensics/ctf-forensics-tspl-printer-usb-capture-bar-bitmap-reconstruct/
draft: false
kb_aliases:
- printer 题解
- TSC 标签打印机 抓包
- TSPL BAR BITMAP 还原
- USB URB_BULK 打印数据
- Printer.pcapng
---

## 一句话结论

一道 USB 抓包取证题（买超市的新标签打印机被截获 USB 流量，求 secret，flag 格式 `flag{0-9a-z_}` 大写转小写）：Wireshark 打开 `Printer.pcapng`，按长度排序找到一条特别大的包，内容里是反复出现的 `BAR 348,439,2,96...` 等 **TSC 标签打印机 TSPL 指令**。查 TSPL 手册确认 `BAR x,y,width,height` 与 `BITMAP X,Y,width,height,mode,bitmap data`；把 BAR 行解析成 `x,y,w,h` 用 PIL 在黑画布贴白矩形（得到上半句），再取 BITMAP 后跟的 26×48=1248 个两位十六进制数按位展开成 26 列×48 行的点阵、镜像翻转（得到后半句），拼起来即 flag。

## 原理

- **取证入口**：附件 `Printer.pcapng`（Wireshark 抓的 USB 流量，含 `URB_BULK out`、`URB_CONTROL in`、`GET DESCRIPTOR Response STRING` 等条目）。按包长度排序，一眼看到一条超大数据（原文排序后“有个特别大”），其数据底部是大量 `BAR ...` —— 标签打印机的控制指令流。
- **TSPL 指令**（查网上“标签打印机抓包数据解析”与手册 `TSC_TSPL_TSPL2_Programming.pdf`）：
  - `BAR x,y,width,height`：在标签上画一个实心条，x/y 是左上角坐标（dots），width/height 为宽高（dots）；
  - `BITMAP X,Y,width,height,mode,bitmap data…`：画位图（width 以字节计、height 以点计，mode 0 OVERWRITE / 1 OR / 2 XOR）；抓包里形如 `BITMAP 138, 75, 26, 48, 1, ff ff ...`。
- **BAR 部分还原**：把数据从 Wireshark 复制到文本（每行 `x,y,w,h`），PIL：
  ```python
  pic = Image.new('RGB', (2000, 2000), 'black')
  for i in txt:                       # i = split(',') 的 [x,y,w,h]
      temp = Image.new('RGB', (int(i[2]), int(i[3])), 'white')
      pic.paste(temp, (int(i[0]), int(i[1])))
  ```
  得到黑底白字的“FLAG{m4y_TSC_...”上半部分。
- **BITMAP 部分还原**：数据里另有一块 BITMAP（宽 26 字节 × 高 48 点 = 1248 个两位 16 进制数，每字节对应一列的 8 个点）；按列 i（0..47）与行 j（0..25）：
  ```python
  for i in range(48):
      for j in range(26):
          x = "{:08b}".format(int(txt[i*26 + j], 16))
          for k in range(8):
              if x[k] == '1': pix[i, j*8 + k] = (255,255,255)
  ```
  注意 tmpl 尺寸/坐标轴（x=列翻转），输出图是**镜像**，水平翻转后得到“hC3pNIkdK”这类字符。
- **拼接**：BAR 图文字 + BITMAP 镜像翻转后的文字，去掉重复拼接边界，大写转小写得最终 flag（原文为 `flag{my_tsc_hc3pnikdk}` 形态）。

## 触发条件

- 拿到 USB/网络抓包（pcapng），含打印机类设备的批量数据（TSPL/TSPL2/EZPL 等标签指令）。
- 数据按 `BAR`/`BITMAP` 等可解析指令编码了图像；工具：Wireshark、PIL、手册。

## 利用步骤

1. Wireshark 打开 `Printer.pcapng`，按 Length 排序，找最大的 URB_BULK 数据包。
2. 查看数据（Follow/Export）发现大量 `BAR x,y,width,height` 文本；搜索“标签打印机抓包数据解析”，下载 TSC TSPL/TSPL2 编程手册确认 BAR/BITMAP 参数。
3. 复制 BAR 行到 `printer.txt`，用 PIL 黑画布 + 白矩形重绘 → 查看图片（可见 flag 前段）。
4. 找 BITMAP 指令及随后的 1248 个 hex 值（26×48）；按 8 bit 位展开画 26×48 点阵，镜像翻转 → 查看图片（flag 后段）。
5. 拼两段文字，按题面 flag 格式调整大小写/大括号，得 flag。

## PoC

```python
# 1) BAR 矩形
from PIL import Image
with open("printer.txt") as f:
    txt = [i.strip().split(",") for i in f.readlines()]
pic = Image.new('RGB', (2000, 2000), 'black')
for i in txt:
    temp = Image.new('RGB', (int(i[2]), int(i[3])), 'white')
    pic.paste(temp, (int(i[0]), int(i[1])))
pic.show()

# 2) BITMAP 26x48 点阵（镜像，需翻转）
def pic2(path):
    txt = open(path).read().split()
    pic = Image.new('RGB', (800, 800), 'black')
    pix = pic.load()
    for i in range(48):
        for j in range(26):
            x = "{:08b}".format(int(txt[i*26 + j], 16))
            for k in range(8):
                if x[k] == '1':
                    pix[i, j*8 + k] = (255, 255, 255)
    pic.save('printer2.png')
```

说明：PoC 按原文脚本整理；原文用 Paint/notepad++ 处理数据并得 flag，本会话未复测。

## 变体与关联

- 变体：EZPL/ZPL、TSPL 的 `TEXT`/`QRCODE`/`BARCODE` 指令也常见于打印机取证（可参照同类手册解析）；位图点阵可按 `width`（bytes）与 `height` 参数一般化。
- 关联：[[ctf-misc-image-grid-pixel-subsample-reconstruct-hidden-image]]、[[ctf-forensics-aztec-barcode-password-appended-image-carve-png-ihdr-height-fix]] 等图像/条码重建类卡。

## 检测与防御

- 出题/防护：打印机数据直接明文传输（USB 无加密）会泄露打印内容，敏感场景需在驱动层加密/审计；本题为取证练习。
- 分析：大包先看协议特征（BAR/BITMAP/TEXT）再查手册；坐标翻转/镜像常是坑点。
