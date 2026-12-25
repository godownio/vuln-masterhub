---
id: ctf-misc-caesar-shifted-base64-data-uri-image
title: 凯撒移位过的 Base64 图片数据：按 data:image 前缀枚举位移还原图片
type: scenario
domain: ctf
path: ctf/misc
technique: caesar-shifted-base64-prefix-enum-image
tags:
- ctf
- misc
- stego
- caesar
- base64
- data-uri
- image
- encoding
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1093
  verified_at: '2026-12-12T23:01:47+08:00'
  notes: 已补读建卡相关图29-32并抽查其余关键图：29密文首行放大核对为ebub:jnbhhf/qoh;cbtf64,（字母整体错1位、符号数字不变），30脚本输出偏移量1且解密为data:image/png;base64,iVBOR...，31还原图片，32图片附加信息工具读出flag；卡片crib枚举(PNG base64前缀iVBOR)与两层流程(PoC)与图一致。抽查01/02零宽文本隐写、18/20/21 文件读取题+SSTI八进制payload、25 comment_me点号禁用的中括号绕过、27/28 ezphp md5数组+env、45佛曰/55png缺头/58OSINT，均与skipped理由所述既有卡覆盖相符；所引9张既有卡均核对存在。卡片无赛事名。0卡项成立，needs_extraction=false；其余57图按策略未读，抽查未发现需要补建卡的内容。
url: /docs/ctf/misc/ctf-misc-caesar-shifted-base64-data-uri-image/
draft: false
kb_aliases:
- 凯撒+Base64
- 位移 Base64 图片
- data URI 前缀枚举
- Base64 文本凯撒爆破
- 移位还原图片
---

## 一句话结论

当附件给出的长文本「看起来像 Base64 图片（data URI）」但直接解码失败或得到乱码时，可能是整段文本的字母被做了固定偏移的凯撒移位：利用已知前缀 `data:image/png;base64,`（或 Base64 中的 PNG 魔数 `iVBORw0KGgo`）枚举 0–25 的位移，找到能还原前缀的 shift 后整段 Base64 解码即可还原图片；再对图片做常规信息/隐写检查取隐藏 flag。

## 原理

- **凯撒移位只作用于字母**：整段文本按字母表偏移 N 位后，数字、`+`、`/`、`=`、逗号等符号不变，因此结果仍是「长相正常」的 Base64 文本，但 `b64decode` 后得不到合法图片头。
- **已知明文前缀做 crib**：data URI 有固定前缀 `data:image/png;base64,`；PNG 文件的 Base64 编码以 `iVBORw0KGgo` 开头（PNG 头 `89 50 4E 47 0D 0A 1A 0A` 的 Base64）。以这些前缀为目标做 0–25 位移枚举，正确位移下前缀会精确复原，误报几乎为零。
- **为什么可行**：凯撒移位是保序单表替换，位移空间只有 26 种；用前缀 crib 一击即中，无需猜测文件类型。
- **第二层**：还原出的正常图片常再叠加图片信息隐写（附加文本/注释、EXIF、LSB 等），按常规图片隐写流程继续检查即可。

## 触发条件

- CTF 附件是一段长文本，字符集接近 Base64（字母/数字/`+/=`），但直接解码失败或输出不是任何已知文件头。
- 文本开头若干字母可整体平移为 `data`（或解码后为 `iVBOR…` 等已知魔数）。
- 有 Python/PIL 或等价环境做位移枚举与图片还原。

## 利用步骤

1. 读取附件文本，确认是单行/多行长字符串且包含大量 Base64 字符。
2. 用凯撒解密函数对整段文本尝试 shift=0–25，检查解密结果是否以 `data:image/` 开头（或解码后是否 `iVBOR`/`\x89PNG` 开头）。
3. 命中后去掉 `data:image/png;base64,` 前缀，Base64 解码得到图片字节，用 PIL 打开并保存为 `.png`。
4. 对还原图片做图片信息/隐写检查：附加信息/注释、EXIF、`strings`、binwalk、LSB 等；本类题常见「图片附加隐藏信息」工具直接给出 flag。

## PoC

```python
import base64, io
from PIL import Image

s = open('qiandao.txt', encoding='utf-8').read().strip()

def caesar(t, shift):
    out = []
    for ch in t:
        if 'a' <= ch <= 'z':
            out.append(chr((ord(ch) - 97 - shift) % 26 + 97))
        elif 'A' <= ch <= 'Z':
            out.append(chr((ord(ch) - 65 - shift) % 26 + 65))
        else:
            out.append(ch)
    return ''.join(out)

for shift in range(26):
    t = caesar(s, shift)
    if t.startswith('data:image/png;base64,'):
        raw = base64.b64decode(t.split(',', 1)[1])
        img = Image.open(io.BytesIO(raw))
        img.save('output.png')
        print('shift =', shift, 'size =', img.size)
        break
```

示例（shift=1）：整段密文按字母整体偏移 1 位解密后，开头即为 `data:image/png;base64,`；还原图片后再用图片信息隐写工具读出隐藏 flag。

## 变体与关联

- **其它整体变换**：整段 Base64 反转（等号出现在开头）见 [[ctf-misc-reversed-base64-binwalk-double-image-fft-watermark]]；还有 ROT13、逐字符 +1/-1、按行移位等，均可用已知前缀 crib 枚举。
- **其它前缀 crib**：JPEG 的 `FFD8FF`、GIF 的 `GIF89a`、ZIP 的 `PK\x03\x04` 都可作为 Base64/字节层枚举目标（如 `iVBOR`/`/9j/`/`R0lGOD`）。
- **后续隐写**：还原图片后接图片附加信息/EXIF/LSB/binwalk，库内已有对应图片隐写与信息附加类卡。
- **边界**：若文本同时被大小写折叠、插入了非字母噪声或做了换表替换，则单一凯撒枚举失效，需要结合频率分析或按题面提示处理。

## 检测与防御

- 此类为 CTF Misc 编码类题目手法，无实际系统攻击面，防御不适用。
- 分析流程上：把「长文本、形似 Base64、直接解码失败/无合法文件头」列为凯撒位移、整串反转、插入字符、换表编码的枚举排查项；用标准文件魔数（在 Base64 中对应固定前缀）做 crib 可快速命中。
