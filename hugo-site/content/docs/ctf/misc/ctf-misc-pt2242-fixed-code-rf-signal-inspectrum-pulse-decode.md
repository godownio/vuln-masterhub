---
id: ctf-misc-pt2242-fixed-code-rf-signal-inspectrum-pulse-decode
title: 固定码射频遥控（PT2242/PT2262 类芯片）抓包解码：inspectrum 打开采样按脉冲宽度判 0/1（长高电平=1、长低电平=0），读出 24 位地址码转十六进制
type: scenario
domain: ctf
path: ctf/misc
technique: pt2242-fixed-code-rf-pulse-width-decode
tags:
- ctf
- misc
- rf
- sdr
- inspectrum
- pt2242
- pt2262
- fixed-code
- pulse-width
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1404
  verified_at: '2026-12-20T03:47:50+08:00'
  notes: 已对照原文及图片核对（inspectrum misc2.cs8、采样率 8000000、24 位、长高=1 长低=0）；未实测
url: /docs/ctf/misc/ctf-misc-pt2242-fixed-code-rf-signal-inspectrum-pulse-decode/
draft: false
kb_aliases:
- PT2242 解码
- PT2262
- 固定码遥控器
- inspectrum 波形
- 脉冲宽度 0/1
- 射频遥控器抓包解码
- 24 位地址码
- 无线遥控 信号分析
---

## 一句话结论

题面给出无线遥控器信号采样与提示「芯片型号 PT2242、24 位有效数据」：PT2242（及同类 PT2262）是固定码芯片，用 inspectrum 打开采样文件（如 `*.cs8`）看解调后的高低电平波形，按脉冲宽度把长高电平判 1、长低电平判 0，逐位读出 24 位地址码，再转成十六进制（原文要求大写）即得答案。

## 原理

- **固定码芯片**：PT2242/PT2262 等学习码/固定码编码芯片用脉冲宽度/位置区分 0/1（三态型还有 F 态），一帧含固定位数的地址/数据位（PT2242 为 24 位有效数据）；同一按键每次发的码不变。
- **采样波形判读**：RF 采样（cs8 等 IQ 文件）在 inspectrum 中打开并设对采样率（原文样例 8000000）后，幅度/频率轨迹随电平跳变；长的高电平脉冲=1、长的低电平脉冲=0（或按芯片手册的脉宽约定），按位读满 24 位。
- **进制转换**：24 位二进制按 4 位一组转十六进制（6 个 hex 字符），注意原文答案要求大写。

## 触发条件

- 有遥控器 RF 采样文件与芯片型号/有效位数提示。
- 能安装 inspectrum（或 URH/gnuradio 等能看波形的 SDR 工具）。
- 采样率、频偏等参数能调出清晰解调波形（原文有教程/样例可参考）。

## 利用步骤

1. 读提示：芯片型号 PT2242、24 位有效数据；确认 PT2242 是固定码芯片及脉宽编码约定。
2. 用 inspectrum 打开采样文件，设置采样率，调 FFT/缩放看解调出的高低电平方波（或参考公开的 PT2242 遥控信号分析教程）。
3. 找完整一帧（同步头之后），按时序逐位判读：长的高电平=1、长的低电平=0。
4. 读出 24 位二进制，按 4 位一组转十六进制（大写）。
5. 提交结果。

## PoC

```text
无脚本 PoC（原文流程）：
inspectrum <capture>.cs8          # 设置采样率（原文样例 8000000）
按波形读 24 位：长高=1，长低=0 -> 二进制 -> 十六进制
```

## 变体与关联

- 关联：[[ctf-misc-lora-gr-lora-signal-decoding]]（LoRa IQ 信号解码）、[[ctf-forensics-nbfm-iq-morse-digit-password-zip]]（IQ 波形 Morse）、[[ctf-forensics-wav-multifrequency-8bit-block-fsk-stego]]（FSK 音频隐写）；对比滚动码方案见 [[iot-vehicle-rke-rolling-code-rolljam-replay]]。
- 变体：PT2262 三态码（0/1/F）与 PT2242 位数不同；若给的是 WAV 需先换算采样率；工具可换 URH、gnuradio、rfcat、RTL_433；脉冲宽度判读可先量最短脉宽作基准比阈值。
- 边界：提示若不给芯片型号需先辨调制（OOK/ASK/2FSK）与位宽；滚动码（KeeLoq）不能用固定码方式直接读。

## 检测与防御

- 检测（防御视角）：对固定码遥控信号可抓包重放/克隆——用 SDR 采集（inspectrum/URH）即可读码并重放；应监控异常 RF 重放。
- 防御：安防/车库门/遥控器等改用滚动码（KeeLoq 等）或带挑战-应答的加密协议并定期换码；对敏感设备避免使用 PT2242/PT2262 等固定码方案。
