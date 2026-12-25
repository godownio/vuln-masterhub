---
id: code-analysis-reverse-obfuscation-cangjie-xor26-string-decrypt
title: 仓颉(Cangjie)自带字符串混淆还原：string_decode 循环单字节 0x26 异或，静态提取密文或运行时断点取明文
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: cangjie-string-obfuscation-xor26-decrypt
tags:
- cangjie
- reverse
- obfuscation
- string-encryption
- xor
- ida
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1127
  verified_at: '2026-12-13T07:07:55+08:00'
  notes: 已对照原文全文核对，0x26单字节异或与string_decode循环及密文样例一致，已软化对象头推测表述，无比赛名
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-cangjie-xor26-string-decrypt/
draft: false
kb_aliases:
- 仓颉字符串混淆
- 仓颉字符串解密
- _const_cjstring_data 解密
- 0x26 异或字符串
- Cangjie string decode
---

## 一句话结论

仓颉编译器自带的字符串混淆在实测样本中只是对字符串数据逐字节异或单字节常量 `0x26`：IDA 中定位形如 `string_decode<hash>()`、从 `_const_cjstring_data` 结构偏移 `+16` 处开始按长度循环执行 `^= 0x26` 的解密函数，把对应密文段提取出来按 `0x26` 异或即可还原全部明文字符串；也可利用运行时自动解密（SMC 式）在解密写入点下断点动态截取明文，运行需附带 `libcangjie-runtime`、`libsecurec` 等仓颉运行库。

## 原理

- **白皮书宣称**：字符串混淆会识别代码中的明文字符串、加密保存，程序初始化时再解密后执行，使外部无法直接从程序文件获取明文。
- **实测算法极弱**：本文样本的解密就是与 `0x26` 逐字节异或。例如密文 `0x69 0x53 0x52 0x06` 异或后得到 `Out `，`0x06` 对应空格、`0x41` 对应 `g`——这是单字节密钥固定 XOR，属于弱混淆，拿到密钥即可批量还原，保护价值有限。
- **静态定位**：直接搜明文字符串会失败，但字符串引用点附近会调用解密函数；函数名可能带哈希后缀（如 `string_decode77193E0F156E`），循环体对 `_const_cjstring_data_0` 结构内偏移 `+16` 起的数据逐字节 `^= 0x26`，以立即数（样本为 `0x40` 量级）为循环上界。
- **动态替代**：混淆字符串在运行时会自动解密，等价于 SMC；在解密函数的写内存处下断点，断下后直接读取字符串对象即为明文。仓颉程序运行依赖运行库，样本未附带 `libcangjie-runtime`/`libsecurec` 时需从官方编译库取同版本。
- **数据布局**：密文位于 `_const_cjstring_data_*` 或 `.data` 段，密文自结构偏移 `+16` 开始，前 16 字节不在该解密循环范围内（对象头/元数据区，原文未展开）；异或还原后会出现 `Out of memory`、`An exception has occurred:` 等标准运行时错误串，可作为密钥与偏移正确的自校验。

## 触发条件

- 目标是仓颉编译且启用字符串混淆的二进制（本文样本为 cjc 编译的 PE）。
- 静态路径：能找到解密函数或其调用点，密文段可完整提取（含循环长度边界）。
- 动态路径：有可运行的仓颉运行库环境与调试器，能定位解密写入点；否则从官方编译库补齐运行库 DLL。

## 利用步骤

1. 明文搜索失败时，先找 `_const_cjstring_data_` 符号（或 `.data` 中规律字节块）并看交叉引用，定位解密函数。
2. 确认解密循环特征：从结构偏移 `+16` 起、逐字节 `^= 0x26`、循环上界为某立即数（样本 `0x40` 量级）。
3. 静态还原：按循环边界提取密文，用 Python/CyberChef 按 `0x26` 异或；用异或结果中的 `Out of memory`、`An exception has occurred:` 等运行时串校验密钥与起点。
4. 动态还原：在解密函数写内存处（或调用返回后）下断点，运行后直接读明文；缺运行库从官方编译库补 `libcangjie-runtime`、`libsecurec`。
5. 还原后回到调用点，按字符串语义定位业务/校验逻辑（或与入口链分析配合找用户 main）。

## PoC

最小验证（取样本密文头部片段，按 `0x26` 异或）：

```python
cipher = bytes([0x69, 0x53, 0x52, 0x06, 0x49, 0x40, 0x06, 0x4B,
                0x43, 0x4B, 0x49, 0x54])       # 样本密文片段
print(bytes(b ^ 0x26 for b in cipher))          # b'Out of memor'
```

核对点：`0x06 ^ 0x26 = 0x20`（空格）、`0x41 ^ 0x26 = 'g'`；完整解密结果含 `Out of memory`、`An exception has occurred:FAKE FKAE...` 等串，与运行时错误文本一致。

## 变体与关联

- 变体：若自定义混淆规则改了密钥，直接从解密函数读取新的 XOR 立即数（或运算类型）即可；若升级为多字节循环密钥/加减/RC4 等，按对应算法还原。
- 关联 [[ctf-reverse-cangjie-segment-transform-btree-print-order]]：该卡分析用户代码里的分段逐字符变换，本卡是编译器自带字符串混淆，触发点与数据位置不同。
- 关联 [[code-analysis-reverse-cangjie-binary-entry-runtime-recovery]]：入口链定位流程中"搜不到明文字符串"的应对即本草稿所述还原步骤。
- 边界：`0x26` 单字节异或仅是公测期本文样本的实测结论，不能假定所有仓颉程序的字符串混淆都相同；版本升级可能更换算法。

## 检测与防御

- 对分析方：字符串搜索失败且发现固定 XOR 立即数循环 + `_const_cjstring_data` 符号时，应优先尝试该还原路径；还原后的运行时错误串可用于快速确认。
- 对开发者：该功能不构成安全边界，敏感常量（密钥、接口地址）不要以编译期字符串形式内嵌，改为运行时从服务端获取或用派生密钥加密。
- 检测指纹：二进制中"固定 `0x26` 异或循环 + 仓颉字符串结构偏移 `+16` + `_const_cjstring_data` 引用"可同时判定语言与混淆使用情况。
