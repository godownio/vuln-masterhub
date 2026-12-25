---
id: ctf-misc-reversed-base64-binwalk-double-image-fft-watermark
title: CTF Misc：等号在前的逆序 Base64 解码出图片 + Binwalk 提取内嵌压缩包 + 双图 FFT 盲水印解码
type: scenario
domain: ctf
path: ctf/misc
technique: reversed-base64-binwalk-double-image-fft-watermark
tags:
- misc
- stego
- base64
- binwalk
- watermark
- fft
- image
- ctf
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1024
  verified_at: '2026-12-10T04:00:48+08:00'
  notes: 已对照原文核对：smn.txt 等号在前逆序后 base64 解码出图片、binwalk/随波逐流发现内嵌文件、压缩包密码（题给）、双图 FFT 盲水印 bwm 脚本 decode（默认 seed 20160930、alpha 3.0、Python2 用 --oldseed）、最终 flag flag{...}，均与正文一致；图09/10 为解码输出的水印图。dedup 除自匹配外无同链；属 CTF 流程卡，无版本。
url: /docs/ctf/misc/ctf-misc-reversed-base64-binwalk-double-image-fft-watermark/
draft: false
kb_aliases:
- 曼波曼波曼波
- 逆序 base64
- bwm.py 盲水印
- 双图盲水印
- FFT 水印解码
- binwalk 嵌套压缩包
---

## 一句话结论

CTF Misc 题给出的文本"像 Base64 但解不开、等号在最前"时，先把字符串整体逆序再 Base64 解码即可还原出图片；图片里再用 Binwalk 提取内嵌 zip（密码常由题面给出），解压得到第二张图；两张图用双图 FFT 盲水印脚本（bwm.py）做 decode，即可提取隐藏的 flag 文本。

## 原理

- **逆序 Base64**：标准 Base64 的 `=` 填充在末尾；若文本是整段 Base64 逆序存放，`=` 会出现在开头，直接解码会失败。把字符串反转后 `base64.b64decode` 即可还原原始二进制（本例为一张 PNG）。
- **Binwalk 嵌套数据**：图片尾部可追加 zip/压缩包等数据而不影响显示；`binwalk` 按文件特征扫描偏移，`binwalk -e`/`dd` 可提取。本例提取出的压缩包有密码提示，解压后再得一张图片。
- **双图 FFT 盲水印（bwm.py）**：将水印图做随机置乱（固定 seed/alpha）后叠加到载体图的频域（`fft2(img) + alpha * shuffle(watermark)`），再逆变换保存；解码时对两张图的频谱做差 `(F2-F1)/alpha`、反置乱即可恢复水印图。需要"原图 + 含密图"两张图，seed/alpha 与脚本默认值一致（默认 seed=20160930、alpha=3.0；Python2 生成的图需加 `--oldseed`）。
- 解出的水印图/文本即 flag（例如 `flag{...}`）。

## 触发条件

- 附件中有疑似 Base64 文本（尤其 `=` 出现在开头）、图片、压缩包或播放时长异常的多媒体文件。
- 图片经 binwalk 能识别出附加数据；题面提示"双图""盲水印""调整"等。
- 两张图片尺寸满足：载体图高度的一半大于水印图高度、宽度大于水印图宽度（bwm.py 的 assert 条件）。
- 已知/默认的盲水印 seed 与 alpha（或按题面提示枚举）。

## 利用步骤

1. 对文本尝试 `text[::-1]` 后 Base64 解码，输出保存为 `.png` 并用 `file` 验证。
2. `binwalk <img>` 查看是否有 zip/7z 等内嵌数据；用 `binwalk -e` 或 `foremost` 提取。
3. 用题面/提示中的密码解压，得到第二张图片。
4. 安装依赖（opencv-python、numpy、matplotlib），运行 `python3 bwm.py decode 原图.png 含密图.png 输出的水印.png`；Python2 结果加 `--oldseed`，必要时调整 `--seed/--alpha`。
5. 查看输出的水印图（常为文字/二维码），或用 OCR/肉眼读出 flag。

## PoC

```python
import base64
line = open('smn.txt').readline().strip()
open('1.png', 'wb').write(base64.b64decode(line[::-1]))
```

```bash
binwalk 1.png
binwalk -e 1.png          # 提取内嵌压缩包
# 解压密码按题面（本例为题目给定口令）→ 得到 2.png
python3 bwm.py decode 1.png 2.png 3.png
# 打开 3.png 读取水印文本
```

## 变体与关联

- 文本编码变体：整体反转、等号在前、每行逆序、Base64 与 hex 混用；解码前先确认字符集与填充位置。
- 携带数据变体：图片尾部拼接 zip、PNG 改高度/CRC、APNG 帧延迟等，见 ctf/misc 下其它隐写卡。
- 盲水印变体：DCT/DWT 水印、`--oldseed`（Python2 随机算法）、不同 seed/alpha、单图（含密图与已知原图）情况。
- 关联：[[ctf-misc-low-frequency-image-downscale-blur-reveal]]（低频隐藏信息）、[[ctf-misc-apng-fctl-delay-num-ascii-stego]]（帧延迟隐写）。

## 检测与防御

- 这是 CTF/取证分析流程，不针对生产系统；检测侧关注「图片附加数据 + 频域水印」两类隐写特征。
- 取证时对可疑文件做 file/binwalk/foremost、比对原图与传播图的频域差异；保留原始文件避免二次压缩破坏水印。
- 生成侧：盲水印需保管 seed/alpha，且不要用默认值；对图片来源做完整性校验。
