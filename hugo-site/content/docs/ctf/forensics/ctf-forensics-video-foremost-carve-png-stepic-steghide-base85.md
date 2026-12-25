---
id: ctf-forensics-video-foremost-carve-png-stepic-steghide-base85
title: 视频容器隐写：foremost 从 mp4 按文件头拆出内嵌图片，PNG 层用 stepic -d 提取下一层、图片再用 steghide extract -sf <图> -p <口令> 取隐写文本，最后 Base85 解码出 flag
type: scenario
domain: ctf
path: ctf/forensics
technique: video-foremost-carve-stepic-steghide-base85-chain
tags:
- ctf
- forensics
- stego
- video
- mp4
- foremost
- steghide
- stepic
- base85
- carving
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1484
  verified_at: '2026-12-21T18:11:12+08:00'
  notes: 已对照原文与 5 张本地图片（04/05/08/09/11）核对：foremost 拆 mp4 → output/png 取图 → stepic -d 取出下一层 thing.jpg → steghide extract -sf 图 -p password → base64.txt → python3 base64.b85decode 完整链与原文命令序列一致；题面提示（stepic 文档链接、非 base64 但用 Python3 base64 模块、password=password）与截图相符；卡片未收录题名、比赛名、flag 字面量、原题 Base85 串与外链。已修正 Base85 判定处的字母表表述并去掉原题 Base85 串前缀示例。音频三段（摩斯波形/MP3Stego/频谱图）已由既有 verified 卡覆盖，skipped 合理。dedup 仅自匹配，related 3 条之载体或下游均不同，判保留。
url: /docs/ctf/forensics/ctf-forensics-video-foremost-carve-png-stepic-steghide-base85/
draft: false
kb_aliases:
- 视频隐写 分离图片
- mp4 内嵌图片隐写
- foremost 视频 隐写
- steghide 提取 视频隐写
- stepic png 提取
- 视频隐写 base85
- Base85 b85decode 隐写
- 视频容器隐写
---

## 一句话结论

CTF 视频隐写的常见套路是把「带隐写信息的图片」嵌进视频文件：用 foremost 对 mp4 按文件头恢复出内嵌图片（如 PNG 落在 `output/png/`），再按图片隐写流程继续——PNG 层用 `stepic -i <png> -d` 取出下一层（得到图片/文件），对得到的图片用 `steghide extract -sf <图> -p <口令>`（口令常由题面直接给出，如 `password`）提取隐写文件，内容若是 Base85（Python3 `base64` 模块、非 base64 字母表）用 `base64.b85decode` 解码即得 flag。

## 原理

- **视频容器可夹带文件**：mp4 由 box 组织，把一整张 PNG/JPEG 嵌进视频（附加在数据区/尾部）不影响正常播放；文件中会出现该图片的文件头魔数（PNG `89 50 4E 47`、JPEG `FF D8 FF`），用文件恢复工具即可切出。
- **foremost 与 ffmpeg 的分工**：foremost 是 carving 工具，按文件头/尾与内建结构恢复文件，`foremost <file>` 默认输出到 `output/` 并按类型分子目录（如 `output/png/`、`output/jpg/`），另写 `audit.txt`；ffmpeg 则是把视频解成逐帧图。对「视频里嵌了一个完整文件」的题用 foremost/binwalk/dd 更对路，对「逐帧隐写」的题才用 ffmpeg 抽帧。
- **分离出的图片只是第一层**：题面/提示出现 `steghide`、`password` 等线索，说明图片本身还带隐写。steghide 支持 JPEG/BMP/WAV/AU 等载体，需要口令：`steghide extract -sf <file> -p <passphrase>`。
- **PNG 层用 stepic**：stepic 是 PNG 的 LSB 隐写工具，`stepic -i <in.png> -d` 解码输出隐藏数据（可重定向为中间文件），所以完整链是「mp4 → foremost → PNG → stepic → 图片/文件 → steghide → 文本」。
- **Base85 判定**：提取出的文本不属于标准 Base64 字母表（含大量 `+ - ^ ? & | }` 等字符），题面提示也说明「不是 base64，但用的是 Python3 的 base64 模块」——对应 `base64.b85decode`（Python 的 b85 实现采用 RFC 1924 字母表，直接 `base64.b85decode(...)` 即可）。
- 这是 CTF 谜题的多层信息隐藏，不是软件漏洞；可复用点是「视频先 carve → 按提示串起 stepic/steghide → 最后一层按字符集选 b85/b64 解码」的排查顺序。

## 触发条件

- CTF Misc 给视频附件（mp4），播放正常；题面/提示含 `password`、`图片`、`隐写`、分离或工具文档链接（如 stepic 文档）等线索。
- 环境有 foremost（或 binwalk）、steghide、stepic、python3。
- 视频里能被 foremost/binwalk 列出内嵌文件（如图片）。

## 利用步骤

1. `foremost <video>.mp4`，查看 `output/` 下按类型分目录的产物（如 `output/png/<编号>.png`）与 `audit.txt`；必要时用 `binwalk -e` 或 `dd` 复看。
2. 按提示走图片隐写：对分离出的 PNG 运行 `stepic -i output/png/<编号>.png -d > thing`（PNG LSB 解码，得到下一层图片/文件）。
3. `steghide extract -sf thing.jpg -p password`（口令来自题面提示）→ 得到 `base64.txt` 一类文本文件。
4. `cat base64.txt` 观察字符集判断是 Base85；在 python3 里 `base64.b85decode(...)`（或 CyberChef From Base85）解码得到 flag。

## PoC

```bash
# 1) 从视频 carve 出内嵌图片
foremost video.mp4
ls output/png/

# 2) PNG 层 LSB 提取下一层
stepic -i output/png/<编号>.png -d > thing

# 3) 用题面给的口令做 steghide 提取
steghide extract -sf thing.jpg -p password
cat base64.txt

# 4) Base85 解码（原文即用 Python3 base64 模块）
python3 - <<'PY'
import base64
print(base64.b85decode(open('base64.txt', 'rb').read().strip()))
PY
```

说明：原文的 Base85 串就是 flag 的编码，此处不抄录；原文命令序列为 `foremost <video>.mp4` → `stepic -i output/png/<编号>.png -d > thing` → `steghide extract -sf thing.jpg -p password` → `cat base64.txt` → `base64.b85decode(...)`。

## 变体与关联

- [[ctf-forensics-foremost-zip-outguess-mp3stego-key-chain]]：foremost 从图片拆出多文件 + zip/outguess/MP3Stego 多层钥匙链（另一条 foremost carve 链）。
- [[ctf-misc-jpeg-steghide-exif-elf-xor-pseudo-zip]]、[[ctf-forensics-cinnamon-image-steghide-zip-binary-leet-chain]]：steghide 从图片提取后的下游链（伪加密 zip、ELF XOR 等）。
- [[ctf-misc-mp4-audio-rhythm-audacity-waveform-morse]]：同为 mp4 载体，但隐写在音轨（Audacity 波形摩斯）。
- 变体：carve 工具换 `binwalk -e`／`binwalk --dd='png:png'`／`dd`；PNG LSB 可换 `zsteg`；逐帧隐写视频题改用 `ffmpeg -i x.mp4 frame_%d.png` 抽帧；最后一层 Base 家族按字符集选 `b64decode`/`b85decode`/`b32decode`。

## 检测与防御

- CTF 识别：视频附件先 foremost/binwalk 看内嵌签名；拆出的图片不是答案而是中间层时，按图片隐写（steghide/stepic/zsteg）继续；题面里的 `password = ...` 往往就是 steghide 口令；「不是 base64 但用 Python3 base64 模块」直接对应 b85decode。
- 内容安全视角：视频容器可夹带任意文件与隐写载荷，只查视频画面/元数据的过滤覆盖不到；上传媒体可做文件签名扫描（binwalk/carve 类）与重编码清洗，对高价值场景按策略限制附件类型。
