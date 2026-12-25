---
id: ctf-forensics-dwt-qim-gchannel-dct-svd-bchannel-dual-watermark
title: PNG 双水印提取：G 通道 DWT-QIM + B 通道 DCT-SVD，用明文图作参照差分还原隐藏消息
type: scenario
domain: ctf
path: ctf/forensics
technique: dwt-qim-dct-svd-dual-watermark-extraction
tags:
- ctf
- forensics
- stego
- image
- watermark
- dwt
- qim
- dct
- svd
- png
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1028
  verified_at: '2026-12-10T06:31:12+08:00'
  notes: 已对照原文与图 09/10/11/07 核对：wm-team steg_allInOne 脚本 G 通道 8x8 Haar DWT 取 LL 均值 QIM（mod<delta/4 或 >3delta/4 记 0，否则 1；调用 extract_watermark1(G,253,8)）与 B 通道 8x8 DCT-SVD 最大奇异值差（需明文图参照；extract_watermark2(B,B_ori,83)）两路提取得消息含 key:79557c2d8f94，与原文脚本与结果一致；R 通道 LSB 提示 flag{...} 与图 09 一致。原文后续未继续解，卡内已注明。
url: /docs/ctf/forensics/ctf-forensics-dwt-qim-gchannel-dct-svd-bchannel-dual-watermark/
draft: false
kb_aliases:
- DWT-QIM 水印
- DCT-SVD 奇异值水印
- wm-team steg_allInOne
- 双水印提取
- G 通道 haar LL QIM
- B 通道 DCT SVD 奇异值差
---

## 一句话结论

图片经 RC4 解密后，先按通道做 LSB/位平面（`zsteg`、`R.reshape(-1)%2`）取出"你懂 DWT-QIM 吗"这类提示；随后用 wm-team 的 steg_allInOne 脚本两路提水印——G 通道按 8×8 分块做 Haar DWT，对 LL 子块均值做 QIM 量化（`avg % delta` 落在 `[delta/4, 3delta/4]` 记 1，否则 0）；B 通道按 8×8 分块做 DCT 再 SVD，用**原始明文图**的对应块比较最大奇异值差（差为 0 记 1，否则 0）——两段比特流拼字节即还原出含下一阶段 key 的隐藏消息。

## 原理

- **DWT-QIM（G 通道）**：8×8 块做二维 Haar 小波，取低频 LL 子块的均值作为载体；QIM 把均值对量化步长 `delta` 取模，用"落点是否在量化区间中央/边缘"编码 1 bit（脚本实现：`mod < delta/4` 或 `mod > 3*delta/4` 判 0，否则 1）。频域低频系数对压缩/缩放鲁棒，人眼不可见。
- **DCT-SVD（B 通道）**：8×8 块先 DCT 再奇异值分解，取最大奇异值 `S[0]` 作为载体；嵌入端通过微调使"加水印图与原始图的 `S[0]` 是否相等"承载 0/1（脚本实现：`S_wm[0] - S_orig[0] == 0` 判 1，否则 0）。提取必须有原始明文图作参照做差分，单凭水印图无法判定。
- **为什么需要两路**：同一张图在不同通道/域叠了两条水印，容量与鲁棒性互补；提取顺序/参数（水印长度 253/83、delta 8/64、分块 8）由题面提示或试读确定，长度传错会截断消息或引入乱码。
- **为什么成立**：QIM 与 DCT-SVD 都是确定性变换，只要算法、通道、块大小、步长、长度与嵌入端一致，逐块读出的 bit 序列必然还原原文；"明文图作参照"把盲水印退化为非盲差分，判据更简单（相等=1）。
- **本案流程**：R 通道 LSB 位流 → 字符串提示（含 `flag{...}` 与 "Do you know DWT-QIM? Now I'll..."）→ wm-team 脚本对 `download.png`（水印图）与 `decrypted_flag.png`（明文参照）两路提取 → 得到 `Hey boy, I'm here to help you, now you'ze one step away from successl let me |ell you key:79557c2d8f94`（原文如此，含识别噪声），后续关卡未在文中继续。

## 触发条件

- 图片题给出加密图与（经弱口令解密后得到的）明文图两份，或提示词中出现 DWT/QIM/SVD 等水印术语。
- 嵌入使用公开脚本（wm-team `steg_allInOne`）或参数可猜的同类实现。
- 通道/块大小/步长/水印长度已知或可枚举（长度可用可见消息长度反推）。

## 利用步骤

1. 先用 `zsteg -a`、随波逐流或 `R.reshape(-1)%2` 逐通道跑 LSB 位流，读提示文本（通道、DWT-QIM、候选长度等）。
2. 确认水印图与明文参照图都存在；对照 wm-team 脚本准备 `extract_watermark1`（G 通道 DWT-QIM）与 `extract_watermark2`（B 通道 DCT-SVD）。
3. 按提示/试读设置参数：分块 8×8、`delta`（本案第一路 8，缺省 64）、`watermark_length`（本案分别 253 与 83）。
4. 两路分别把 bit 串按 8 位转字节（大端）解码为字符串；长度不对时微调直到可读。
5. 汇总两段消息得到下一阶段 key/提示，继续后续解密。

## PoC

```python
# 依赖 pywt/cv2/numpy；脚本结构来自 wm-team steg_allInOne（原文引用）
from PIL import Image
import numpy as np
from Crypto.Util.number import long_to_bytes

p = np.array(Image.open('download.png').convert('RGB'))
R, G, B = p[:, :, 0], p[:, :, 1].astype(np.float32), p[:, :, 2].astype(np.float32)
B_ori = np.array(Image.open('decrypted_flag.png').convert('L'))

# 1) R 通道 LSB 位流读提示
bits = R.reshape(-1) % 2
print(long_to_bytes(int(''.join(map(str, bits)), 2)).replace(b'\x00', b''))

# 2) G 通道 8x8 Haar DWT，LL 均值 QIM（delta=8）
import pywt
def extract_qim(block, delta):
    m = np.mean(block.flatten()) % delta
    return '0' if (m < delta/4 or m > 3*delta/4) else '1'

def extract_watermark1(Gw, length, delta=64):
    out, k = [], 0
    for i in range(0, Gw.shape[0], 8):
        for j in range(0, Gw.shape[1], 8):
            if k >= length * 8: break
            blk = Gw[i:i+8, j:j+8]
            if blk.shape != (8, 8): continue
            LL = pywt.dwt2(blk, 'haar')[0]
            out.append(extract_qim(LL, delta)); k += 1
    return long_to_bytes(int(''.join(out), 2)).decode('utf-8', 'ignore')

print(extract_watermark1(G, 253, 8))

# 3) B 通道 8x8 DCT + SVD，最大奇异值差判 bit（需明文 B_ori 作参照）
import cv2
def dct2(b): return cv2.dct(b.astype(np.float32))
def extract_watermark2(Bw, Bo, length):
    out, k = [], 0
    for i in range(0, Bw.shape[0], 8):
        for j in range(0, Bw.shape[1], 8):
            if k >= length * 8: break
            Sw = np.linalg.svd(dct2(Bw[i:i+8, j:j+8]))[1]
            So = np.linalg.svd(dct2(Bo[i:i+8, j:j+8]))[1]
            out.append('1' if Sw[0] - So[0] == 0 else '0'); k += 1
    return long_to_bytes(int(''.join(out), 2)).decode('utf-8', 'ignore')

print(extract_watermark2(B, B_ori, 83))
# 输出含：...key:79557c2d8f94
```

（`download.png`/`decrypted_flag.png` 为文中文件名；参数按原文脚本调用 `extract_watermark1(G,253,8)`、`extract_watermark2(B,B_ori,83)`。）

## 变体与关联

- 单域变体：蓝通道 8×8 DCT 系数 (3,4) 的 QIM（`QIM_STEP=36`）提取 pyc 见 [[ctf-forensics-png-dct-qim-blue-channel-pyc-alpha-lsb]]；本卡是 G 通道 DWT-LL QIM + B 通道 DCT-SVD 双水印，域与判据不同。
- 盲水印变体：无明文参照时用双图 FFT 盲水印 `bwm.py`（[[ctf-misc-reversed-base64-binwalk-double-image-fft-watermark]]）。
- 参数变体：`delta`/块大小/长度随嵌入代码变化，可用已知消息前缀（如 `flag{`）对齐 bit 序（MSB/LSB first）。
- 局限：原文在得到 key 后未继续完成该题；提取脚本来自 wm-team 公开文章，参数与判据以该脚本为准。

## 检测与防御

- 检测（CTF/取证）：图像经 DWT/DCT 后 LL 均值或最大奇异值分布异常、成块周期性；已知明文差分可暴露 SVD 载体改动。
- 防御（真实业务水印）：使用带密钥的水印与随机化块索引/步长；不要公开嵌入脚本与原始图；将水印与加密分离。
