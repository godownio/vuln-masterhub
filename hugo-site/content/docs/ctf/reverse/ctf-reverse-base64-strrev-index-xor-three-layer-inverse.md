---
id: ctf-reverse-base64-strrev-index-xor-three-layer-inverse
title: 三层可逆编码逆向：标准 Base64 → strrev 字符串反转 → 逐字符与下标 i 异或，按逆序还原 .rdata 常量得 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: base64-strrev-index-xor-three-layer-inverse
tags:
- ctf
- reverse
- base64
- strrev
- xor
- index-xor
- ida
- vc-x64
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1351
  verified_at: '2026-12-17T08:03:15+08:00'
  notes: 已对照原文全文与全部 24 张图片核对：IDA 伪代码 base64→strrev→逐字符与下标 i 异或→比较 0x39 字节常量、a9eetw4DFh4xu 16 字节可打印前缀与 56 字节导出数组、程序回显假 flag（==Qfz...ZM 反转解码为 flag{I_am_A_fake_flag_23333}）均与截图一致；PoC 已本地复算得 flag{Congratulations_U_FiNd_the_trUe_flXg}；CTF 题无版本/CVE；无 sources/source_url；无比赛名或题目名；未执行原文 PoC
url: /docs/ctf/reverse/ctf-reverse-base64-strrev-index-xor-three-layer-inverse/
draft: false
kb_aliases:
- base64 反转 下标异或 逆向
- strrev 异或下标 还原
- 三层编码逆序还原
- 逐字符异或下标 i
- 反转 base64 假 flag
---

## 一句话结论

程序把输入依次做标准 Base64 编码 → `strrev` 字符串反转 → 逐字符与下标异或（`dst[i] = i ^ src[i]`），再与 .rdata 中的常量数组比较。按逆序还原：常量逐字节异或下标 i → 反转字符串 → base64 解码，即得 flag。

## 原理

- 伪代码流程（VC++ x64 程序，F5 后可见）：
  1. `sub_7FF7EBA11590(a1 + 144, (a1 + 384), *(a1 + 64))` —— 对输入做标准 base64 编码；
  2. `strrev(a1 + 176)` —— 反转字符串；
  3. for 循环 `*(a1 + 592 + i) = i ^ *(a1 + 176 + i)` —— 逐字符与下标 i 异或（循环条件用 strlen 动态取长）；
  4. while 循环把结果与 `v1[208]`（内存中紧随其后的常量）逐字节比较，相等则输出“祝贺你，你输入的flxg是正确的！”。
- 每一步都可逆：异或自逆（同一个 i 再异或一次恢复原值）；`strrev` 自逆；base64 解码是编码的逆。因此按相反顺序操作：xor 下标 i → reverse → base64 decode。
- **诱饵**：程序会回显“你解密到得到的flxg为:”一段倒序的 base64（输入 `flag{123456}` 显示 `==QfzMzMzIzXnFGbm9VZrFmZfF0XtF2XJt3Z4xmZ`）；把它反转后 base64 解码得到的 `flag{I_am_A_fake_flag_23333}` 是假 flag。真正的校验对象是 .rdata 中的常量数组（`qmemcpy((a1 + 800), a9eetw4DFh4xu, 0x39ui64)` 拷贝的 0x39 字节）。
- **常量形态**：常量数组前 16 字节恰好可打印（`9eEtw_4_d_fh<4XU`），被 IDA 识别为字符串 `a9eetw4DFh4xu`；其后为不可打印字节，整体是“加密后的 flag”。在数据视图用 Shift+E →「C unsigned char array (hex)」可导出 `unsigned char ida_chars[] = { 0x39, 0x65, ... 0x5B, 0x6D };`（56 个有效字节）。

## 触发条件

- CTF 逆向题：输入经多层可逆变换（编码/反转/异或）后与内嵌常量比较；程序无壳、VC++ x64（Exeinfo 识别 Microsoft Visual C++ v14.0 - 2015 - (x64)）。
- 能从“祝贺/不正确”提示字符串的交叉引用进入比较函数并读到伪代码（本例 sub_7FF7EBA1498F）。
- 常量数组位于 .rdata、可静态读取（未加密/未运行时解密）。

## 利用步骤

1. Exeinfo PE 确认 64 位、未加壳；IDA x64 载入，Shift+F12 在字符串窗口找到“祝贺你，你输入的flxg是正确的！”/“你的flxg不正确！”，对其取 X-ref 进入 sub_7FF7EBA1498F，F5 得伪代码。
2. 读流程：base64 → strrev → 与下标异或 → 与 `a1+800` 处常量比较；注意伪代码里 `qmemcpy(..., a9eetw4DFh4xu, 0x39)` 指明常量与长度。
3. 双击 `a9eetw4DFh4xu` 到 .rdata，Shift+E 选「C unsigned char array (hex)」导出加密数组。
4. 写脚本逆序还原：`enc[i] ^ i` 拼字符串 → 字符串反转 → `base64.b64decode`。
5. 把结果喂给程序验证（会提示输入正确）。

## PoC

```python
import base64
enc = [0x39, 0x65, 0x45, 0x54, 0x77, 0x5F, 0x34, 0x5F, 0x64, 0x5F,
       0x66, 0x68, 0x3C, 0x34, 0x58, 0x55, 0x7F, 0x43, 0x21, 0x4B,
       0x7F, 0x20, 0x43, 0x76, 0x5F, 0x20, 0x4C, 0x4D, 0x7A, 0x53,
       0x70, 0x7D, 0x56, 0x4D, 0x65, 0x47, 0x4C, 0x5D, 0x71, 0x43,
       0x18, 0x6F, 0x47, 0x48, 0x42, 0x18, 0x1C, 0x4D, 0x74, 0x45,
       0x01, 0x69, 0x00, 0x4D, 0x5B, 0x6D]

aa = ''.join(chr(enc[i] ^ i) for i in range(len(enc)))
# aa = '9dGWsZ2XlVlc09VZoR3Xk5UaG9VVfNnbvlGdhxWd0Fmcn52bDt3Z4xmZ'
print(base64.b64decode(aa[::-1]))
# b'flag{Congratulations_U_FiNd_the_trUe_flXg}'
```

```text
# 诱饵（输入 flag{123456} 时程序回显）
==QfzMzMzIzXnFGbm9VZrFmZfF0XtF2XJt3Z4xmZ  --反转+base64解码-->  flag{I_am_A_fake_flag_23333}（假）
```

## 变体与关联

- 变体：同一思路的“多层可逆编码”在入门逆向题中常见（base64 / 反转 / 异或下标 / 循环 key）；若异用的是循环 key 而非下标，见 [[ctf-reverse-base64-custom-table-then-repeating-xor]]、[[ctf-reverse-base64-table-index-mutation]]。
- 变体：程序自带的“解密结果”回显走的是同一变换链但对用户输入，可能只是诱饵；答案必须从与比较常量做逆运算得到。
- 关联：[[ctf-reverse-byte-multiply-reverse-26-byte-check-inverse]]、[[ctf-reverse-odd-even-split-index-permutation-xor]]、[[ctf-reverse-mod3-rotating-xor-constant-xref-hidden-validation]]。
- 边界：某一步不可逆（取模/截断/有损变换）时不能直接反推；若异或 key 与长度/内容相关需先看全伪代码或动态调试。

## 检测与防御

- CTF 验证：顺序必须是编码顺的逆序——本题编码为 base64 → strrev → xor i，则解码为 xor i → strrev → b64decode；做反了得到乱码。
- 防御视角：此类编码变换只是混淆不是加密，不要用可逆编码隐藏 flag/密钥。
