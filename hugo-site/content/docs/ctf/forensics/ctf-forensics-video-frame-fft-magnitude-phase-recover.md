---
id: ctf-forensics-video-frame-fft-magnitude-phase-recover
title: 视频帧二维 FFT 幅度/相位谱分离隐写：归一化谱图加 min/max 记录逆变换恢复原始帧
type: scenario
domain: ctf
path: ctf/forensics
technique: video-frame-fft-magnitude-phase-spectrum-recover
tags:
- ctf
- forensics
- stego
- fft
- video
- image
- magnitude
- phase
- numpy
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1022
  verified_at: '2026-12-10T04:03:54+08:00'
  notes: 已对照原文核对：脚本对每帧 fft2+fftshift、m=log(abs(fft))、p=angle(fft)，struct.pack(!ff,m.min,m.max) 写 r 文件，mapping 归一化到 0-255 合成 1.mkv/2.mkv；恢复侧 m_rec=img/255*(max-min)+min、p_rec=img/255*2pi-pi、magnitude=exp(m_rec)、ifftshift+ifft2 取实部，均与原文及恢复脚本一致；本题结果 flag{...} 与原文一致。补读图 12/30（相位/幅度谱帧）与正文相符。未验证点：8 位量化损失与帧序对齐要求为原理层说明；未执行脚本。CTF 题无组件版本，未设 affected_versions。
url: /docs/ctf/forensics/ctf-forensics-video-frame-fft-magnitude-phase-recover/
draft: false
kb_aliases:
- FFT IFFT 视频隐写
- 频域视频隐写恢复
- 幅度谱相位谱分离
- log magnitude phase spectrum stego
- 频谱图视频还原
---

## 一句话结论

给出的视频隐写脚本把每帧做二维 FFT，把对数幅度谱与相位谱分别归一化成 8 位灰度图并合成两段视频，同时用二进制文件按帧记录 `m.min()`/`m.max()`；按逆过程读取两级谱图、用记录的 min/max 反归一化幅度谱、按 `[-π, π]` 反归一化相位谱，重建复数谱后 `ifftshift + ifft2` 取实部，即可逐帧恢复出隐藏视频/字符。

## 原理

- **二维 DFT 可逆**：对每一帧图像 `I` 计算 `F = fftshift(fft2(I))` 后，`I = real(ifft2(ifftshift(F)))`。幅度 `|F|` 与相位 `angle(F)` 完整描述了 `F`，因此把两者分别存成图像即可无原始视频地重建。
- **对数幅度压缩动态范围**：直接存 `|F|` 动态范围过大，脚本先取 `m = log(|F|)`，并把每帧的 `m.min()`、`m.max()` 以两个网络字节序 float（`struct.pack('!ff', ...)`）写入二进制文件 `r`；恢复时用这对值把 0–255 的灰度图线性映射回 `m`（`m_rec = img/255*(max-min)+min`）。没有 `r` 就无法恢复幅度尺度。
- **相位映射**：`np.angle(F)` 取值 `[-π, π]`，脚本用 `mapping()` 线性映射到 `[0,255]`；逆映射为 `p_rec = img/255*2π - π`。
- **复数谱重建**：`magnitude = exp(m_rec)`，`F_rec = magnitude * exp(1j * p_rec)`；再做 `ifftshift`（把零频分量移回角落）与 `ifft2`，取实部（原始图像为实数），归一化到 0–255 保存为帧。
- **量化误差**：中间谱图是 8 位灰度，属于有损压缩；但在本题视频帧结构简单（谱图呈圆环状、能量集中）时，恢复的帧足以看清隐藏内容（本题恢复出 `flag{...}` 画面）。
- **工程细节**：原脚本用 ffmpeg 把 `secret.mp4` 拆成 `%03d.png`，处理后再把 `m/`、`p/` 目录分别合成 `1.mkv`、`2.mkv`；恢复脚本要求两侧帧数一致、`r` 大小等于帧数 × 8 字节。

## 触发条件

- 题目给出「一段/两段频谱视频（幅度谱、相位谱）+ 二进制范围文件 `r`」或直接给出谱图目录 `m/`、`p/`；
- 能获得原始处理脚本或能从谱图形态（中心亮、环状能量）判断是 2D FFT 幅度/相位分离；
- 帧序列文件名一一对应，且能按帧顺序读取 `r` 中 8 字节 min/max。

## 利用步骤

1. 用 ffmpeg 把幅度谱视频与相位谱视频拆成 PNG 帧序列（或直接使用给定的 `m/`、`p/`）。
2. 按帧序读取 `r`，每次 `struct.unpack('!ff', 8字节)` 得到该帧 `m_min`、`m_max`。
3. 幅度谱反归一化：`m_rec = img_m/255*(m_max-m_min)+m_min`；相位谱反归一化：`p_rec = img_p/255*2π - π`。
4. 重建复数谱：`F = exp(m_rec) * exp(1j*p_rec)`；`img = np.real(np.fft.ifft2(np.fft.ifftshift(F)))`。
5. 对 `img` 做 0–255 归一化并保存为帧，ffmpeg 合成视频查看隐藏内容/逐帧 OCR 取 flag。

## PoC

```python
import os, struct
import cv2
import numpy as np

def mapping(data, down=0, up=255):
    dmax, dmin = data.max(), data.min()
    if dmax - dmin == 0:
        return np.full(data.shape, (up + down) // 2, dtype=np.uint8)
    out = (data.astype(np.float64) - dmin) * (up - down) / (dmax - dmin) + down
    return np.clip(out, down, up).astype(np.uint8)

m_files = sorted(os.listdir('m'))
p_files = sorted(os.listdir('p'))
assert len(m_files) == len(p_files)
os.makedirs('recovered', exist_ok=True)

with open('r', 'rb') as r:
    for i, (mf, pf) in enumerate(zip(m_files, p_files)):
        img_m = cv2.imread(os.path.join('m', mf), cv2.IMREAD_GRAYSCALE)
        img_p = cv2.imread(os.path.join('p', pf), cv2.IMREAD_GRAYSCALE)
        raw = r.read(8)
        if len(raw) < 8:
            break
        m_min, m_max = struct.unpack('!ff', raw)

        m_rec = (img_m.astype(np.float64) / 255.0) * (m_max - m_min) + m_min
        p_rec = (img_p.astype(np.float64) / 255.0) * (2 * np.pi) - np.pi

        magnitude = np.exp(m_rec)
        fft_rec = magnitude * np.exp(1j * p_rec)
        img = np.real(np.fft.ifft2(np.fft.ifftshift(fft_rec)))

        cv2.imwrite(os.path.join('recovered', mf), mapping(img))
```

```text
ffmpeg -i 1.mkv m/%03d.png      # 幅度谱视频 -> m/
ffmpeg -i 2.mkv p/%03d.png      # 相位谱视频 -> p/
# 运行上述恢复脚本后：ffmpeg -framerate 25 -i recovered/%03d.png out.mp4
# 本题恢复出的画面/逐帧内容即 flag：flag{...}
```

## 变体与关联

- [[ctf-forensics-audio-per-char-single-frequency-fft]]、[[ctf-forensics-wav-multifrequency-8bit-block-fsk-stego]] 是音频一维 FFT 的同类隐写；本卡是图像/视频帧二维 FFT 的幅度-相位分离存储，恢复需额外的 min/max 元数据。
- [[ctf-misc-low-frequency-image-downscale-blur-reveal]] 属于图像低频/模糊恢复，与本卡的频域拆分为不同手法。
- 变体：若题目只给幅度谱视频，可尝试仅按幅度重建（丢失相位，图像结构不可辨，只能看到能量分布）；若 `m`/`p` 未归一化而是浮点 npy，则直接复数重建，无需 `r`。
- 边界：8 位量化损失细节；`r` 必须与帧序严格对应；`ifftshift` 与 `fftshift` 用反会导致频谱镜像。

## 检测与防御

- 该手法用于 CTF/取证恢复，不是攻击面；防守视角的对应点是「媒体文件的频域隐写」：检查视频/图像帧的频谱异常（中心对称的环状/条带能量）、配套的二进制边文件（每帧 8 字节 float 对）、以及视频帧数与边文件大小的整数关系。
- 对恶意隐写载荷：按帧做 `fft2` 幅度/相位可视化即可暴露嵌入结构；对可疑边文件按 `!ff`/`<ff` 解析验证。
