---
id: code-analysis-reverse-windows-custom-key-rotation-xor-string-decrypt
title: 自定义 key 轮换异或字符串解密：0x20 字节 key 每字符轮换（公式一 key[0]^(key[0xD])^(key[0x7])、公式二 key[0xE]^key[0x1F]^key[0x11]^key[0x19]），密文字节 ^(公式一^公式二) 解出 API 名
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: custom-key-rotation-xor-string-decrypt
tags:
- windows
- malware-analysis
- string-decrypt
- xor
- key-schedule
- reverse-engineering
- api-resolution
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1532
  verified_at: '2026-12-22T14:19:40+08:00'
  notes: 已对照原文文字与截图核对：0x20 字节 key、公式一 key[0]^key[0xD]^key[0x7]、公式二 key[0xE]^key[0x1F]^key[0x11]^key[0x19]、每字符密文异或（公式一值^公式二值）后轮换、0x80 次轮换；按截图 key 行的初始 key 重放可复现第 1 次、第 2 次与 0x80 次后结果，与截图及原文给出的 0x80 次结果一致；已修正卡内把第 1 次轮换结果误作初始 key 的错误；custom_xor 函数体原文未给出，已注明；affected_versions 原文未标注，不设置。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-custom-key-rotation-xor-string-decrypt/
draft: false
kb_aliases:
- key 轮换异或解密
- custom_xor 字符串解密
- 0x80 次 key 轮换
- 公式一 公式二 key
- 动态获取 API 地址 字符串解密
- keylist 轮换 异或
---

## 一句话结论

某木马用自研的 key 轮换 + 异或算法保护 API 名字符串：key 长 0x20 字节，轮换由公式一 `key[0]^(key[0xD])^(key[0x7])` 与公式二 `key[0xE]^key[0x1F]^key[0x11]^key[0x19]` 参与计算新 key 字节并移位（原文称轮换进行 0x80 次变换，样本初始 key `3C 4A D5 C0 ... 9A 5B` 经 0x80 次轮换后变为 `AC 93 F0 81 ...`）；解密时每个密文字节 `^ (公式一的值 ^ 公式二的值)`，同时轮换 key 再解下一字符，解出的 API 名用于动态解析函数地址。

## 原理

- **key 与初始值**：key 长度 0x20 字节；截图 key 行给出的样本初始 key 为
  `3C 4A D5 C0 46 0E 1B 78 C5 E2 E9 6C 0E D7 DE 50 5A 4D A9 A6 6F 09 CC 7A 7C 88 A0 50 44 92 9A 5B`
  （`93 3C 4A ... 92 9A` 是第 1 次轮换后的结果，见下）。
- **两个公式**（截图）：
  - 公式一：`f0 ^ (key + 0xD) ^ (key + 0x7)`；
  - 公式二：`*(BYTE *)(key + 0xE) ^ *(BYTE *)(key + 0x1F) ^ *(BYTE *)(key + 0x11) ^ *(BYTE *)(key + 0x19)`。
- **轮换**（原文文字）：每次轮换做 0x80 次计算；每次计算把 key 中索引为 0 的值用公式一计算、索引为 e 的值用公式二计算，并把索引 1-F 与 F-1F 的内容分别用上次轮换时 key 的 0-C 与 E-1E 内容替换。截图示例：初始 key 为 `3C 4A D5 C0 ... 9A 5B`，第 1 次轮换后为 `93 3C 4A ... 92 9A`（索引 0 为公式一结果 93、索引 0xE 为公式二结果 40），第 2 次为 `86 93 3C 4A ... 6C FC 40 ... 92`（其余字节整体右移一位，新字节补入索引 0 与 0xE，旧索引 0xD 与 0x1F 被丢弃）；经过 0x80 次轮换后的 key 为
  `AC 93 F0 81 6D DE 45 24 D7 7F B6 44 F4 45 CA DB 6E 1F A6 00 8B E7 41 B4 40 0E CB 05 32 08 FF C6`。
- **解密循环**（截图伪代码，函数体内标注“公式一的值/公式二的值”）：

```c
if ( len > 0 )
{
  buf = a2;
  do
  {
    key_1 = custom_xor(key_1, key_2, (int)keylist);       // key_1=公式一的值, key_2=公式二的值
    LOBYTE(key_1) = buf[a3 - (_DWORD)a2] ^ key_1;         // 密文字节 ^ key 字节
    *buf++ = key_1;
    --i;
  }
  while ( i );
}
```

  即每解一个字符：先用 custom_xor(公式一值, 公式二值, keylist) 得到 key 字节，与密文字节异或得明文，然后继续下一字符（同步轮换 key）。
- **用途**：动态获取 API 地址——函数名字符串经该算法解密后再交给 GetProcAddress/LoadLibrary 使用，隐藏导入表与 API 名。
- **边界说明**：原文未给出 `custom_xor` 的函数体（截图只到调用处），轮换的逐步细节以原文文字与 key 示例截图为限。

## 触发条件

- 恶意样本中存在 0x20 字节 key 的轮换/异或解密例程，密文字符串在内存中按字节还原为 API 名/字符串。
- 分析视角：定位初始 key、两个公式与 custom_xor 调用点即可离线重放解密。

## 利用步骤

分析步骤（非攻击步骤）：

1. 找到字符串解密函数（特征：循环内对缓冲区逐字节 `^`，并调用带 keylist 的轮换函数）。
2. 提取 0x20 字节初始 key 与两个公式常量（0xD/0x7、0xE/0x1F/0x11/0x19）。
3. 按“每字符异或一次、同步轮换 key”的顺序重放解密，或直接在调试器中在解密函数返回处 dump 明文。
4. 用轮换示例（初始 `3C 4A ... 9A 5B` → 第 1 次 `93 3C ... 92 9A` → 第 2 次 `86 93 ... 92` → 0x80 次后 `AC 93 ... FF C6`）校验实现是否正确。
5. 解出的 API 名用于还原样本的动态解析调用（GetProcAddress）与行为链。

## PoC

按原文文字与截图整理的骨架（custom_xor 函数体原文未给出，需按样本补全）：

```c
// 公式一、公式二（对 0x20 字节 key）
uint8_t f1(uint8_t *k) { return k[0] ^ k[0xD] ^ k[0x7]; }
uint8_t f2(uint8_t *k) { return k[0xE] ^ k[0x1F] ^ k[0x11] ^ k[0x19]; }

// 解密单个字符（截图伪代码）：密文字节 ^ (公式一 ^ 公式二)，之后轮换 key
uint8_t dec_byte(uint8_t c, uint8_t *k) {
    return c ^ (f1(k) ^ f2(k));
}
```

样本 key 轮换示例（截图）：

```text
初始 key : 3C 4A D5 C0 46 0E 1B 78 C5 E2 E9 6C 0E D7 DE 50 5A 4D A9 A6 6F 09 CC 7A 7C 88 A0 50 44 92 9A 5B
第1次    : 93 3C 4A D5 C0 46 0E 1B 78 C5 E2 E9 6C 0E 40 DE 50 5A 4D A9 A6 6F 09 CC 7A 7C 88 A0 50 44 92 9A
第2次    : 86 93 3C 4A D5 C0 46 0E 1B 78 C5 E2 E9 6C FC 40 DE 50 5A 4D A9 A6 6F 09 CC 7A 7C 88 A0 50 44 92
...
0x80 次后: AC 93 F0 81 6D DE 45 24 D7 7F B6 44 F4 45 CA DB 6E 1F A6 00 8B E7 41 B4 40 0E CB 05 32 08 FF C6
```

## 变体与关联

- 同一样本链：[[code-analysis-reverse-windows-dropper-tail-config-table-zlib-dll-loadlibrary]]（尾部配置表 dropper）、[[code-analysis-reverse-windows-c2-init-random-key-hash-ack-mutex-name]]（C2 初始化通信）。
- 同类字符串解密/API 隐藏思路：滚动 XOR、RC4、API 哈希（如 [[code-analysis-reverse-obfuscation-dridex-api-hash-crc32-xor-key]]）。
- 变体：key 长度、公式常量、每字符轮换次数与移位方向可改；custom_xor 可能以表驱动或加法代替异或。
- 边界：若解密前 key 已被轮换过（例如每字符前先轮换），需按样本实际调用顺序对齐。

## 检测与防御

- 检测：样本中出现 0x20 字节常量 key + 逐字节异或循环 + 调用自研轮换函数；运行时监控解密后 GetProcAddress 解析出的敏感 API（VirtualAlloc、LoadLibrary、CreateProcess 等）。
- 防御：对关键 API 调用做行为监控（不依赖 API 名字符串）；内存扫描解密后的字符串与函数指针表。
