---
id: ctf-misc-image-binary-base64-known-plaintext-anchor-search
title: 图片二进制中藏 Base64 文本：把已知明文线索（flag 前缀/提示词）先 base64 编码作锚点，在文件文本视图中搜出片段再拼接解码
type: scenario
domain: ctf
path: ctf/misc
technique: image-binary-base64-known-plaintext-anchor-concat
tags:
- ctf
- misc
- stego
- base64
- image
- known-plaintext
- strings
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1427
  verified_at: '2026-12-20T14:30:00+08:00'
  notes: 已对照原文与图02-07核对：题面（图02）提示 base64 与末尾关键词 py、答案格式，base64 编码已知明文作锚点、记事本逐字符缩短搜索（图04/06）、两段片段拼接后 base64 解码（图07），与卡片流程一致；卡片未含题目名/赛事名/flag 值。dedup_review 核对成立：既有内存镜像 base64 前缀卡为单次 strings 命中，载体与拼接流程不同。domain=ctf 与 path=ctf/misc 一致；原文无组件版本；非 DoS。
url: /docs/ctf/misc/ctf-misc-image-binary-base64-known-plaintext-anchor-search/
draft: false
kb_aliases:
- 图片源码隐写
- 记事本搜索图片 base64
- base64 已知明文锚点搜索
- GIF 源码隐写 base64
- base64 片段拼接解码
- 图片文本视图隐写
---

## 一句话结论

当题目提示「图片源码」并给出答案格式和关键词（如 flag 前缀、某个提示词）时，把已知明文先做 base64 编码得到锚点，在图片文件的文本视图（记事本/`strings`）中搜索锚点（命中不了就逐字符缩短），即可定位藏在图片二进制里的 base64 片段，把多处片段拼成完整 base64 串再解码，还原出 flag。

## 原理

- **隐藏物是明文 ASCII 的 base64 文本**：出题人把答案的 base64 串（可能分成几段）直接写在图片文件的可打印数据区（GIF/JPEG 注释、附加数据、或追加在文件末尾），二进制用记事本打开是乱码，但 base64 文本段是可打印 ASCII，能被文本搜索直接命中。
- **已知明文可作为锚点**：base64 每 3 字节明文编码成 4 个字符，前面的字符只依赖前面的明文字节；因此已知的明文前缀（旗标格式前缀之类）编码后，其前若干字符必定原样出现在完整 base64 串的开头。对锚点做「逐次缩短直到命中」，即使中段错位也能找到匹配。
- **关键词提示同理**：题目给的第二个提示词（如提示答案末尾的某个词）base64 编码后，同样能在隐藏串的末尾段附近搜到（对齐可能偏移，需缩短匹配，如搜其前 2 个编码字符）。
- **为什么不是 LSB/其他隐写**：图片像素显示正常、Stegsolve 等常规手段无果时，文本搜索「源码」是这类题的第一切入点；本题提示「下 base 雨」「最后一条街叫做 py」分别对应 base64 和末尾关键词。

## 触发条件

- 题目给出图片文件，提示指向「源码/文本/编码」，且给出了答案格式（旗标前缀）或关键词线索。
- 图片二进制里存在可打印的 base64 文本（即可用 `strings`/记事本搜到 base64 字符集的长串）。
- 已知明文（前缀/提示词）在完整 base64 串中以对齐 4 字符组（或只差尾字节）的形式出现。

## 利用步骤

1. 按题目提示对已知明文前缀做 base64 编码（例如旗标前缀），取前若干编码字符作为锚点。
2. 用记事本或 `strings` 打开图片文件，搜索锚点；未命中就逐字符缩短锚点，直到命中（原文即「一次一次的尝试，每一次尝试就减少几个字符」）。
3. 命中位置所在的可打印 base64 片段即答案串的一段；记下完整片段。
4. 对题目给的提示词同样做 base64 编码并在文件中搜索，得到另一段片段。
5. 把片段按正确顺序拼接（必要时补齐 4 字符对齐组），base64 解码得到答案。

## PoC

```bash
# 1) 生成锚点：已知旗标前缀 → base64，取其前若干字符搜索
python3 -c "import base64; print(base64.b64encode(b'flag{'))"    # 例：ZmxhZ3s=
# 对齐关系：前缀不足 3 字节整组时最后 4 字符组会受后续明文影响，可缩短到前 4/8 字符再搜

# 2) 在图片的文本视图里搜索（记事本 或 strings）
strings -n 8 image.gif | grep -n "ZmxhZ"
strings -n 6 image.gif | grep -n "cHl"      # 对提示词（如 "py"）的 base64 前缀搜索，对齐偏移时再缩短

# 3) 拼出完整 base64 串后解码（示例串为占位演示，非原文）
echo 'ZmxhZ3t0ZXN0X2ZsYWd9' | base64 -d
```

## 变体与关联

- 变体：隐藏物可放在 JPEG/GIF 注释、文件尾部附加数据、PNG 文本块（tEXt），工具可换 `strings`、`binwalk -e`、十六进制编辑器。
- 变体：非对齐锚点搜不到时，可不依赖锚点直接 `strings image.gif | grep -E '^[A-Za-z0-9+/=]{16,}$'` 找整段 base64。
- 关联：[[ctf-misc-caesar-shifted-base64-data-uri-image]]（base64 文本被移位变换的另一路）、[[ctf-misc-base64-padding-bit-stego-recover]]（base64 等号位填充比特隐写，另一种在 base64 上做文章的思路）。
- 边界：若隐藏串被再次编码/加密（如反序、异或），需先还原外层再解码；锚点搜索只在已知明文确实出现在明文末尾之前时有效。

## 检测与防御

- 检测：对图片文件做 `strings`/`binwalk` 检查可疑的 base64 长串、注释段与尾部附加数据。
- 防御（发布侧）：发布前用图像库重新编码/重采样，去除注释与附加数据；不把敏感信息以任何编码写进静态文件。
