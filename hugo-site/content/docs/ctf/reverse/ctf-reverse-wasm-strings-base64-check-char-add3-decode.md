---
id: ctf-reverse-wasm-strings-base64-check-char-add3-decode
title: WASM 逆向：strings 提取 base64 码表与密文，_check 逐字符 +3 变换，base64 解码后逐位减 3 还原 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: wasm-strings-base64-check-char-add3-decode
tags:
- reverse
- wasm
- webassembly
- base64
- strings
- shift-cipher
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1396
  verified_at: '2026-12-19T22:47:29+08:00'
  notes: 已对照原文核对 strings 取 base64、_check 逐字符 +3 与减 3 还原；原文未给受影响版本
url: /docs/ctf/reverse/ctf-reverse-wasm-strings-base64-check-char-add3-decode/
draft: false
kb_aliases:
- wasm base64 加 3
- wasm strings 提取 flag
- 逐字符加 3 还原
- wasm _check 逆向
- base64 偏移位移 flag
---

## 一句话结论

校验逻辑只在 wasm 里的题，`strings` 往往能直接看到 base64 码表串（`ABCDEFG...`）与一段 base64 密文；解码长度与 wasm 反编译里 `_check` 对字符串长度的判断一致，`_check` 对输入每个字符做 `+3` 再比较，说明密文就是 flag 每字符 +3 后的结果——base64 解码后逐字节减 3 即得 flag。

## 原理

- **strings 直接暴露**：wasm 数据段中自定义 base64 码表与 base64 密文是明文 ASCII，`strings flag.wasm` 即可看到长 base64 串和 `ABCDEFG...` 码表串。
- **`_check` 逻辑**：反编译 wasm 可见 `_check` 对输入字符串逐字符循环，每个字符 `+3` 后与内存目标串比较，并有长度判断（解码后长度 38 与之一致）。
- **还原**：对 base64 串解码得到 38 字节，每字节 `-3` 就是 flag。
- **为什么成立**：这只是"base64 编码 + 单常数移位"的静态变换，码表与密文都留在数据段且变换是逐字符独立的。
- **边界**：若码表被改写为自定义字母表，需按该码表解码；若变换不是常数位移（查表/滚动 XOR），需按 `_check` 逻辑照抄逆运算。

## 触发条件

- 题目提供 `.wasm` 文件作为校验逻辑；
- strings 可见 base64 码表与长 base64 串；
- 反编译 `_check` 发现对每个输入字符一致的加法/位移比较。

## 利用步骤

1. `strings` 看 wasm 中可疑的长 base64 串与码表串。
2. 用 wasm2wat / IDA / Ghidra 反编译，定位 `_check` 的逐字符变换（+3）与长度判断。
3. base64 解码密文，对每字节 −3 得 flag 并验证格式。

## PoC

```python
import base64
blob = "<strings 得到的 base64 密文>"
print(''.join(chr(c - 3) for c in base64.b64decode(blob)))
# 若为自定义码表：base64.b64decode(blob, altchars=...) 或按码表手工解码后再 -3
```

## 变体与关联

- 其它 wasm 逆向卡：[[ctf-reverse-wechat-miniprogram-embedded-wasm-extract-xor]]（字节 XOR 校验）、[[ctf-reverse-wasm-login-fnv1a-feistel-xorshift-keystream]]、[[ctf-reverse-wasm-login-date-now-timestamp-bruteforce]]。
- 变体：自定义 base64 字母表；变换改为多字节/查表/滚动 XOR；wasm 嵌在 APK 或小程序包内需先 dump 出 `\0asm` 段。

## 检测与防御

- 分析侧：wasm 题优先 strings + wasm2wat，再上动态执行/逐字符 oracle。
- 出题侧：避免常数位移 + 明文 base64 数据段，改用真算法或运行时生成密钥。
