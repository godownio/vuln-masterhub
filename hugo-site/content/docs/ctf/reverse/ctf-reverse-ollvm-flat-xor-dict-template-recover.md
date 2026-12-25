---
id: ctf-reverse-ollvm-flat-xor-dict-template-recover
title: OLLVM 平坦化校验的 XOR 已知模板反推：以 .data 31 字符字典串（脚本补前导 0 成 32 字符 dic）为参照，三组 16 dword 常量数组异或还原 32 字节输入
type: scenario
domain: ctf
path: ctf/reverse
technique: ollvm-flat-xor-dict-template-two-half-recover
tags:
- ctf
- reverse
- xor
- known-plaintext
- dictionary-template
- linux
- elf
- ollvm
- control-flow-flattening
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1394
  verified_at: '2026-12-19T20:55:08+08:00'
  notes: 已对照原文还原脚本与截图核对：dic/xor1/xor2/xor3 数组与脚本公式 flag1[i]=xor1[i]^ord(dic[i])、flag2[i]=xor2[i]^ord(dic[i+16])^xor3[i]^ord(dic[i]) 与原文一致（xor3 与 xor1 相同）；XOR 段 0x411A4A、常量区 0x613850 首两 dword 0x68/0x1C、比较 loc_412385 与截图一致；小修正：.data 明文串截图为 31 字符（长度 0x1F，12345…z），原文脚本 dic 为补前导 0 的 32 字符串，已更正卡内标题/正文多处表述并同步 staging 草稿；原文未给脚本运行输出，confidence=medium 合理。卡内无比赛名/题目名/作者名/来源 URL/文章 ID；domain=ctf 与 path 首段一致；原文未声明受影响版本，未填 affected_versions 正确；dedup duplicate 仅自身，其余为 new。
url: /docs/ctf/reverse/ctf-reverse-ollvm-flat-xor-dict-template-recover/
draft: false
kb_aliases:
- 字典串 XOR 模板反推
- 已知模板异或还原输入
- xor1 xor2 xor3 数组还原
- 两段 16 字节异或反推
- 常量数组 XOR 字典串
---

## 一句话结论

当 OLLVM 平坦化的校验最终只是“输入经过以 XOR 为主的变换后与表比较”，而程序 .data 中又带有一段可读的 31 字符字典串（`12345abcdefghijklmnopqrstuvwxyz`；原文脚本在首位补 `0` 写成 32 字符的 `dic = '012345abcdefghijklmnopqrstuvwxyz'`）时，不必把平坦化逻辑全部逆完：在 XOR 段前后 dump 缓冲区并整理出 16 项常量数组 xor1/xor2/xor3，按 `flag[0:16][i] = xor1[i] ^ dic[i]`、`flag[16:32][i] = xor2[i] ^ dic[16+i] ^ xor3[i] ^ dic[i]` 直接异或，就能还原 32 字节输入。

## 原理

- **XOR 的可逆与线性**：XOR 自逆（`A ^ B ^ A = B`），任意两个已知量异或可得第三个。当校验所依赖的常量/期望值由程序内置的固定字典串线性组合而来时，输入、常量数组、字典模板三者构成可解的线性关系，不必按平坦化控制流逐块复原公式。
- **原文的还原式**：32 字节输入被拆成两半各 16 字节，原文脚本（dic 为把 .data 中 31 字符明文串首位补 `0` 得到的 32 字符串 `012345abcdefghijklmnopqrstuvwxyz`）为
  `flag1[i] = xor1[i] ^ dic[i]`
  `flag2[i] = xor2[i] ^ dic[i+16] ^ xor3[i] ^ dic[i]`（i = 0..15，且 xor3 与 xor1 相同）
  说明第一半只与 xor1 及字典前半相关，第二半还要再叠上 xor2、xor3 与字典前半。
- **常量数组从哪来**：都在动调里拿。大缓冲区（原文 `ds:dword_6130D0`）按 `index*4` 索引，前 32 个 dword 放输入；随后常量写入区（0x613850 起，首两个 dword 为 0x68、0x1C）与输入区做 XOR，只有前 0x10 个 dword 被改写（如 0x16,0x15,0x7B,0x36,…）。把 XOR 前后的值与常量区记录成 16 项数组，对应脚本里的 xor1/xor2/xor3。
- **为什么先确认比较点**：最终 `loc_412385` 是 `mov esi, ds:dword_6130D0[rdx*4]; movsx edi, byte_613050[rdx]; cmp esi, edi; cmovnz eax, ecx`——逐 dword 与字节表比较；看到它即可确认“缓冲区 = 期望值”，于是用字典串/常量数组与缓冲区值异或反推该变换前的输入。
- **成立前提**：这段校验里的数据变换保留 XOR 线性关系（原文另有 `buffer[index] += buffer[index-1]` 累加与常量写入，但作者脚本表明最终两半仍可写成上述 XOR 式）；若比较前出现不可逆哈希或非线性混合，直接异或不成立。

## 触发条件

- 待还原的校验含 XOR 变换：调试时能看到 `xor` 作用在输入缓冲区与常量数组上，最终是逐项比较（如 `cmp dword buf[i], byte table[i]`）。
- 程序内嵌一段可读的固定字符串（原文 .data 为 31 字符 `12345abcdefghijklmnopqrstuvwxyz`，作者脚本补前导 `0` 后作 32 字符 dic 使用）作为常量/模板/期望值来源，可作为长度与输入分片（16+16）对齐的已知模板。
- 能动态调试并在 XOR 指令前后 dump 缓冲区与常量区（或用静态数据直接取常量）。
- 输入长度固定（原文 32 字节）且被均匀分片。

## 利用步骤

1. `strings` 找到 .data 里的可读字典串（原文 31 字符 `12345abcdefghijklmnopqrstuvwxyz`）和长度提示（32）；对字典串交叉引用，确认它被校验代码使用。
2. 动调走到 XOR 段（原文在 0x411A4A `xor eax, ds:dword_6130D0[rcx*4]`），在前后各 dump 一次缓冲区：只有前 0x10 个 dword 改变（0x16,0x15,0x7B,0x36,0x67,0x32,0x33,0x32,0x63,0x3C,0x6D,0x3C,…）。同时记下常量区（0x613850 起首项 0x68、0x1C）与输入区的位置关系。
3. 整理出三组 16 项常量数组 xor1/xor2/xor3（xor3 与 xor1 相同）；可把异或结果与对应的字典字符试算，确认得到可打印输入。
4. 写脚本：`flag1[i] = xor1[i] ^ ord(dic[i])`，`flag2[i] = xor2[i] ^ ord(dic[i+16]) ^ xor3[i] ^ ord(dic[i])`，拼成 32 字节。
5. 把结果喂回程序，验证是否走到成功分支。

## PoC

```python
dic = '012345abcdefghijklmnopqrstuvwxyz'
xor1 = [0x68,0x1C,0x7C,0x66,0x77,0x74,0x1A,0x57,0x06,0x53,0x52,0x53,0x02,0x5D,0x0C,0x5D]
xor2 = [0x04,0x74,0x46,0x0E,0x49,0x06,0x3D,0x72,0x73,0x76,0x27,0x74,0x25,0x78,0x79,0x30]
xor3 = xor1  # 原文脚本中与 xor1 相同

flag = ''.join(chr(xor1[i] ^ ord(dic[i])) for i in range(16))
flag += ''.join(chr(xor2[i] ^ ord(dic[i + 16]) ^ xor3[i] ^ ord(dic[i])) for i in range(16))
print(flag)
```

说明：dic 为原文脚本写法（.data 明文串为 31 字符 `12345…z`，脚本首位补 `0` 凑成 32 字符），xor1/xor2 由动调 dump 的常量/缓冲区整理而来。原文只给出脚本、未给出运行输出，本卡未复跑，confidence 记 medium。

## 变体与关联

- 前置动调方法（如何在该 OLLVM 平坦化样本里用断点/F4 快速找 XOR 段与比较点）见 [[code-analysis-reverse-obfuscation-ollvm-cff-ida-debug-f9-f4-buffer-anchor]]。
- 同类 XOR 线性反推：[[ctf-reverse-android-native-luajit-xor-keystream-cancel]]（用 XOR 线性关系消去 keystream）、[[ctf-reverse-two-stage-flag-seeded-sbox-custom-feistel]]（动调 dump 后按 Feistel 链反推）。
- 变体：字典串长度/分片方式不同（如 8×4）时按分片重排下标；若变换是 XOR 加减常量混合，按执行顺序逆序还原（先逆后加的次序不能乱）；若比较表是静态数组，可直接用表项代替字典串。
- 边界：原文脚本中 xor3 与 xor1 相同、两半公式不对称（第二半多 XOR 了 dic[i]），套用前应按实际 dump 的常量重新推导公式，不要照抄下标。

## 检测与防御

- 这是逆向/题解场景，不对应生产系统攻击面。
- 对软件保护方：校验常量不要由明文可读字符串直接线性组合；避免使用可逆且可离线复现的变换；改用服务端校验或带密钥的哈希/签名，并加密比较表。
- 对分析方：先确认变换是否保留 XOR 线性关系，是则优先离线推导；没有核对关系前不要盲抄公式。
