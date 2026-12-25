---
id: ctf-misc-fft-sine-sum-frequency-bin-byte-recovery
title: 采样是若干正弦 sin(x·f) 叠加（x=i·2π/(N-1)，N=1500）：FFT 幅度谱峰位下标即频率字节（numpy 0 起 / MATLAB 峰位减 1），交互 8 轮还原 flag
type: scenario
domain: ctf
path: ctf/misc
technique: fft-sine-sum-frequency-bin-byte-recovery
tags:
- ctf
- misc
- fft
- signal-processing
- numpy
- math
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1399
  verified_at: '2026-12-20T01:05:25+08:00'
  notes: 已对照原文与图21（MATLAB 四峰 X=17/68/162/169）及本批另一篇同题 writeup 的 numpy 脚本核对：x=i·2π/(N-1)、N=1500、4 频点=4 字节、np.fft 取前半谱 abs(Y/L)>3、交互 8 轮、MATLAB 1 起峰位减 1 均一致（x 公式出自另一篇同题 C++ 枚举代码）；已把别名中的题名表述改为通用词；PoC 为整理版（省略 token 步骤），未复跑。
url: /docs/ctf/misc/ctf-misc-fft-sine-sum-frequency-bin-byte-recovery/
draft: false
kb_aliases:
- FFT 求正弦频率
- sin 叠加 频域 求字节
- 频点下标等于频率
- numpy fft 峰值解频率字节
- MATLAB fft 读频率
- FFT 幅度谱 频点即字节
---

## 一句话结论

服务端每轮给一组等距采样点，是若干正弦 `sin(x·f)` 的叠加（原文 `x[i] = i·2π/(N-1)`、N=1500、每轮 4 个频率=4 个字节）：`sin` 是单频信号，直接对采样做 FFT 取幅度谱，**尖峰所在的下标就是频率 f**（numpy 0 起；MATLAB 1 起则峰位减 1）；每轮读 4 个峰得 4 字节，交互 8 轮拼出 flag。（不想 FFT 也可离线 O(C(256,4)) 枚举四元组比对 sin 和，但 FFT 是 O(N log N) 的直达做法。）

## 原理

- **题目模型**：每轮 `y[i] = sin(x[i]·a) + sin(x[i]·b) + sin(x[i]·c) + sin(x[i]·d)`，x 均匀铺在 0..2π（`x[i] = i·2π/(N-1)`，N=1500），a,b,c,d ∈ 0..255 即 4 个待求字节。
- **为什么峰位就是频率**：N 点 DFT 里 `sin(2π·k·i/N)` 的幅度谱只在第 k 号频点（及对称的 N−k）出现尖峰；本处 x 步进 2π/(N−1)（近似 2π/N），`sin(x·f)` 的峰就落在第 f 个 bin 附近。
- **numpy 做法**：`Y = np.fft.fft(S)`；`P2 = np.abs(Y)/L`；前半 `P1 = P2[:L//2+1]`；`P1[i] > 阈值`（原文 >3）的 i 即频率（每轮 4 个尖峰）。阈值按轮次/噪声调。
- **MATLAB 做法**：`y = importdata(...)`；`Y = fft(y); plot(abs(Y))`；图上对称的四个正弦频率里，**最高点的横坐标减 1 就是频率**（MATLAB 1 起索引，减 1 换成 0 起）。
- **对称性**：实序列幅度谱关于 N/2 对称，`abs(Y)` 有 k 与 N−k 成对峰，只取前半段（0..N/2）避免把 N−k 也当频率。
- **离线暴力对照**：枚举 4 个字节 O(C(256,4))，用前几项算 `sin(x·a)+…` 与 y 比 eps 也能解（数据不变可离线跑），但慢；FFT 一步到位。
- **答案格式**：8 轮 × 4 字节 = 32 字节，通常即 flag。

## 触发条件

- 交互式 misc/密码学题给出若干等距采样点，模型为「若干单频正弦之和」，待求量是各正弦的频率/整数参数；
- 采样点足够（1500 点铺满 2π 周期，频点分辨率 1），频率为 0..255 整数；
- 每轮结构相同、可重复交互（原文 8 轮）；
- 手里有带 FFT 的工具（numpy / MATLAB / Octave）。

## 利用步骤

1. 连服务，收每轮 JSON 数组 `S`（1500 个浮点）。
2. `Y = np.fft.fft(S)`，`P1 = np.abs(Y)[:L//2+1] / L`。
3. 找超过阈值的峰位 `res = [i for i, v in enumerate(P1) if v > 3]`（原文 4 个），即 4 个频率字节。
4. 把 `' '.join(res)` 发回；重复 8 轮，读回 flag。
5. （MATLAB 路径）`Y = fft(y); plot(abs(Y))`，读最高点横坐标 − 1。

## PoC

```python
import json, numpy as np
from pwn import *

L = 1500
p = remote('<host>', <port>)
p.recvuntil(b'hint:'); p.sendline(b'y')
for _ in range(8):
    data = p.recvuntil(b']')
    S = json.loads(data)
    Y = np.fft.fft(S)
    P1 = np.abs(Y / L)[:L // 2 + 1]
    res = [str(i) for i, v in enumerate(P1) if v > 3]
    print(res)
    p.send(' '.join(res).encode())
print(p.recv(1024))
```

```matlab
% MATLAB/Octave 版
y = importdata('samples.txt');
Y = fft(y);
plot(abs(Y));
% 读图上对称峰中最高点的横坐标，减 1 即为频率字节
```

## 变体与关联

- 同域 FFT 题：[[ctf-forensics-audio-per-char-single-frequency-fft]]（音频按段 FFT 主频还原字符）、[[ctf-forensics-wav-multifrequency-8bit-block-fsk-stego]]（WAV 频域多频点 FSK 隐写）、[[ctf-reverse-dft-real-imag-array-ifft-flag]]（代码里是 DFT，逆变换还原）。
- 离线枚举思路（不依赖 FFT）：对 4 字节枚举 + `sin` 求和比对 eps，O(C(256,4))，数据不变可离线跑。
- 边界：x 不是整周期或频率非整数时峰会泄漏到邻近 bin，需插值/按模型拟合；有噪声时阈值与峰个数要调；只有知道 x 的定义才能把 bin 直接对回频率（x = i·2π/(N−1) 时峰位≈f）。

## 检测与防御

- 这不是 Web 攻防而是 CTF misc 题型技巧；出题视角若要避免「一步 FFT 出」，可混入相位/噪声/非等距采样，或把待求量从频率改为相位等单次 FFT 读不出的量，或加交互限制。
- 审题：看到「等距采样 + 正弦叠加 + 待求字节」直接上 FFT；取峰后只取前半谱、MATLAB 记得减 1。
