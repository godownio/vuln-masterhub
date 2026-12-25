---
id: ctf-forensics-snow-passwordless-xor-key-hex-decode
title: 无密码 SNOW 空白隐写提取 XOR key，Hex + XOR 解出隐藏内容
type: scenario
domain: ctf
path: ctf/forensics
technique: snow-passwordless-xor-key-hex-decode
tags:
- ctf
- forensics
- stego
- snow
- whitespace
- xor
- hex
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1125
  verified_at: '2026-12-13T06:35:40+08:00'
  notes: 已对照原文与图片核对；SNOW.EXE -C 输出 xorkey:helloworld，Hex 加 XOR 独立复算得到 flag
url: /docs/ctf/forensics/ctf-forensics-snow-passwordless-xor-key-hex-decode/
draft: false
kb_aliases:
- SNOW 无密码提取
- 空白隐写
- 空格制表符隐写
- xorkey 隐写
- snow -C
---

## 一句话结论

文本文件在十六进制视图中行尾出现大量空格/制表符时优先怀疑 SNOW 空白隐写；无密码场景下 `SNOW.EXE -C 文件` 可直接提取隐藏串（本例输出 `xorkey:helloworld`），该串就是下一层密钥，对题给 Hex 密文做 From Hex + XOR（key=`helloworld`）即还原明文。

## 原理

- **SNOW 空白隐写**：SNOW 把数据编码为每行行尾的空格/制表符序列（空格/制表符对应比特，换行位置参与编码），文本外观几乎不变；`-C` 为提取模式，`-p` 指定密码，缺省为无密码。
- **为什么先看行尾**：正常文本行尾很少出现成组的空格+制表符混合；用 `cat -A`、`xxd` 或 010 查看可见 `20`/`09` 交替分布，且文件体积与可见文本量不匹配。
- **提取结果即下一层密钥**：隐藏串常以 `key:value`、`xorkey:...`、短口令等形式给出；拿到后对另一段 hex/base64 密文做异或即可。
- **异或层**：`plain[i] = cipher[i] XOR key[i mod len(key)]`；key 为可打印短串（如单词）时可直接在 CyberChef 的 XOR 算子中输入。

## 触发条件

- 文本/源码/日志类文件行尾有异常的空格、制表符或空白密度异常。
- 题面未给密码或提示"无密码"；SNOW 可直接提取。
- 另有一段 hex/base64 编码的密文等待解码。
- 文件可能带 `.txt` 后缀但内容并非普通文本（如二进制伪装）。

## 利用步骤

1. 用 `xxd`/010 查看文件，确认行尾空白模式（`20`/`09` 成组出现）。
2. 无密码执行 `SNOW.EXE -C <file>`；若有提示密码则在题面/元数据中找 `-p` 参数。
3. 读取输出，识别是否为密钥形式（如 `xorkey:helloworld`）。
4. 在 CyberChef 中依次 `From Hex` → `XOR`（key 选 UTF8，Standard 模式），或写脚本按 key 循环异或。
5. 检查输出是否符合 flag 格式，必要时继续下一层解码。

## PoC

```bash
# 1) 无密码提取空白隐写
SNOW.EXE -C .\hidden.txt
# 输出示例: xorkey:helloworld

# 2) Hex + XOR 解出明文（CyberChef 等价逻辑）
python - <<'EOF'
from binascii import unhexlify
ct = unhexlify("2c243f2f3b3114345d0a0909333f06100143023b2c55020912")
key = b"helloworld"
print(bytes(b ^ key[i % len(key)] for i, b in enumerate(ct)))
EOF
```

## 变体与关联

- **带密码 SNOW + 尾随 ZIP + ZipCrypto 明文攻击**：见 [[ctf-forensics-snow-whitespace-binwalk-known-plaintext-zip]]，本卡是其无密码、输出直接作为 XOR key 的简化变体。
- **其他空白/不可见字符隐写**：零宽字符、Unicode 变体选择符、行尾单字符编码，见 [[ctf-misc-zero-width-unicode-binary-quinary-stego]]、[[ctf-misc-unicode-variation-selector-hex-stego]]。
- **提取结果用途**：口令（解压）、XOR key（本卡）、AES key（继续解密二进制）。
- **边界**：文件经压缩/重排后行尾空白可能被规范化，SNOW 数据被破坏；无密码提取失败时需考虑题面提示的密码或并非 SNOW。

## 检测与防御

- 发布/外发文本前去除行尾空白（编辑器"trim trailing whitespace"），可消除 SNOW 类隐写的载体。
- DLP 与隐写检测：统计行尾空格/制表符比例、行长度分布、空白字符熵；异常高密度即告警。
- CTF 识别：十六进制视图中每行末尾出现规律性 `20`/`09` 组合、文件大小远超可见内容时，先试 SNOW。
