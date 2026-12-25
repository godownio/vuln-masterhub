---
id: ctf-reverse-tea-family-standard-xtea-xxtea-identification-decrypt
title: TEA 家族标准算法逆向识别与解密：0x9E3779B9 定家族，按移位组合区分 TEA（<<4>>5 xor，32 轮）/ XTEA（<<4>>5>>11，三参 num_rounds）/ XXTEA（>>5<<2>>3<<4，rounds=6+52/n 两层循环）
type: scenario
domain: ctf
path: ctf/reverse
technique: tea-family-xtea-xxtea-identification-decrypt
tags:
- reverse
- crypto
- tea
- xtea
- xxtea
- identification
- decryption
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1374
  verified_at: '2026-12-18T19:07:47+08:00'
  notes: '已对照原文与全部 14 张图核对：XTEA 原理图/Wiki 简介（64-bit block、128-bit key、建议 64 轮）、IDA 中 encrypt(sub_400840) 前 edi=20h=32 轮与移位 <<4/>>5/xor 3/<<4/>>5/>>11/xor 3、XXTEA 原理图（>>5<<2>>3<<4、Xr-1/Xr/Xr+1、D=[(r/ω)+1]*0x9E3779B9、K_{r⊕(D>>2)}）、IDA 中 n 与 1 比较、mov ecx 34h + add ecx 6 配 idiv 得 rounds=6+52/n、shr 2 / xor 3 得 e、F5 case 980830996: v52 -= 1640531527、>>5<<2>>3<<4 移位与两层循环均与原文/截图一致；XTEA/XXTEA 标准 C 代码、两道自出题校验器与解题代码（decipher(32) 密文 0x26a2468c/0x3e96ab16；btea(-2) 密文 0x368b9b57/0xb36a54b6）、check_index{3,1,0,2} 字节置换与反序 hex 包装均核对无误。dedup 复查仅命中本卡自身，6 条 related 为魔改变体/具体题/总览，非同链。domain=ctf 与 path 第一段一致；非版本化漏洞卡，未设 affected_versions；卡内无出处 URL/题目名。'
url: /docs/ctf/reverse/ctf-reverse-tea-family-standard-xtea-xxtea-identification-decrypt/
draft: false
kb_aliases:
- XTEA 识别与解密
- XXTEA 识别与解密
- TEA 家族特征识别
- 0x9E3779B9 TEA 家族
- xtea decipher
- btea 负 n 解密
- TEA XTEA XXTEA 区分
---

## 一句话结论

逆向校验函数里看到常量 `0x9E3779B9` 及成组的移位/异或即可判定 TEA 家族，再按「主加密部分的移位组合 + 循环结构」区分三者：TEA 为 `<<4, >>5, xor` 固定 32 轮；XTEA 为 `<<4, >>5, >>11, xor`、`key[sum&3]` 与 `key[(sum>>11)&3]` 两处下标、encipher 三参 `num_rounds`；XXTEA 为 `>>5, <<2, >>3, <<4`、`rounds = 6 + 52/n` 的两层循环与 `btea(v, n, key)`（n>1 加密、n<-1 解密）；确认后用对应的 `decipher(num_rounds, v, key)` 或 `btea(v, -n, key)` 逆推即可。

## 原理

- **家族指纹**：`0x9E3779B9`（delta，golden ratio）是 TEA/XTEA/XXTEA 共用常数；见到它就基本锁死 TEA 家族，再细分。
- **TEA**：主加密部分 `<<4, >>5, xor`，固定 32 轮，密钥下标固定 `key[0..3]`，64 位块（v[2]）。
- **XTEA**：修正 TEA 的弱点，主加密部分变为 `<<4, >>5, >>11, xor`；两处 key 下标分别是 `key[sum & 3]` 与 `key[(sum>>11) & 3]`；`encipher(num_rounds, v[2], key[4])` 多了一个 `num_rounds` 参数控制轮数（常见 32 轮），64 位块 + 128 位密钥。原文在 IDA 中总结的识别特征：常量 `0x9E3779B9`、key 128 bit、enc 64 bit、一个 num_round 控制循环、特征操作值 4/5/11/3。
- **XXTEA**：`#define DELTA 0x9e3779b9`，`MX = (((z>>5^y<<2) + (y>>3^z<<4)) ^ ((sum^y) + (key[(p&3)^e] ^ z)))`，`e=(sum>>2)&3`；`btea(uint32_t *v, int n, uint32_t const key[4])` 以 `n>1` 为加密、`n<-1` 为解密，`rounds = 6 + 52/n`（n 为 32 位字数）；两层循环（外层 rounds 次，内层 n-1 次 / 逆序 n-1→1 + 首尾收尾）；数据为 32*i 位（i≥2，至少 64 位）任意长度。原文 IDA 中识别特征：`mov ecx, 34h`(52) + `add ecx, 6` 配 `idiv` 得 rounds、`shr 2 / xor 3` 得 e、移位 `>>5 <<2 >>3 <<4`、两层循环。
- **解密**：XTEA 的 `decipher` 从 `sum = delta * num_rounds` 起，每轮先 `v1 -= (((v0<<4)^(v0>>5)) + v0) ^ (sum + key[(sum>>11)&3])`，`sum -= delta`，再 `v0 -= ...`（对称逆序）；XXTEA 直接同一 `btea` 传负 n。
- **原文出题包装（密文还原）**：期望密文不直给——一个字用 4 个字节按 `check_index[] = {3,1,0,2}` 与数据字数组乱序比较（`check_enc[i] != flagLong[check_index[i]]`），另一个字写成反序的 hex 字符串（先 `reverse()` 再 `htoi` 成大端整数）；解题时按比较关系把字节重新拼回 32 位字，再调解密。
- **边界**：delta/移位/key 下标被魔改时不按标准式逆推，需按变体改写（见关联卡）；端序（32 位小端存储）弄反也会解出乱码。

## 触发条件

- 逆向校验逻辑：输入（常见 hex 或 `flag{...}` 形式）被拆成 32 位字 → 多轮移位/异或/加和循环 → 与固定数组/常量比较。
- 反汇编或字符串里出现 `0x9E3779B9` 及密集的 `shl/shr/xor/and 3`。

## 利用步骤

1. 在 IDA 里搜常量 `0x9E3779B9`，定位引用它的加密函数。
2. 看主循环的移位组合与 key 下标区分算法：`<<4>>5`+固定 key → TEA；`<<4>>5>>11`、`sum&3` 与 `(sum>>11)&3`、三参数 → XTEA；`>>5<<2>>3<<4`、`rounds=6+52/n`、两层循环 → XXTEA。
3. 确认参数：字数组长度 n、轮数（num_rounds 或 6+52/n）、key 4 个字、delta 是否标准、端序。
4. 把期望密文按题目包装还原为 32 位字数组（注意字节置换、hex 逆序、大小端）。
5. 调 `decipher(num_rounds, v, key)`（XTEA）或 `btea(v, -n, key)`（XXTEA）解密；按题目格式输出。

## PoC

```c
/* 原文 XTEA decipher（解密） */
void decipher(unsigned int num_rounds, uint32_t v[2], uint32_t const key[4]) {
    unsigned int i;
    uint32_t v0=v[0], v1=v[1], delta=0x9E3779B9, sum=delta*num_rounds;
    for (i=0; i < num_rounds; i++) {
        v1 -= (((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum + key[(sum>>11) & 3]);
        sum -= delta;
        v0 -= (((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + key[sum & 3]);
    }
    v[0]=v0; v[1]=v1;
}
```

```c
/* XXTEA：n<-1 为解密（原文 btea 摘录） */
#define DELTA 0x9e3779b9
#define MX (((z>>5^y<<2) + (y>>3^z<<4)) ^ ((sum^y) + (key[(p&3)^e] ^ z)))
void btea(uint32_t *v, int n, uint32_t const key[4]) { /* n>1 加密；n<-1 解密：n=-n; rounds=6+52/n; sum=rounds*DELTA; ... */ }
```

```c
/* 原文两道自出题的解密调用（期望密文已按 check_index/反序 hex 还原为 32 位字） */
uint32_t k[4] = {2,2,3,4};
uint32_t xtea_enc[2] = {0x26a2468c, 0x3e96ab16};   decipher(32, xtea_enc, k);       /* 得到 flag 两段 */
uint32_t xxtea_enc[2] = {0x368b9b57, 0xb36a54b6};  btea(xxtea_enc, -2, k);          /* 得到 flag 两段 */
```

## 变体与关联

- 关联：[[code-analysis-reverse-crypto-encoding-identification-decrypt]]（加密算法识别总览，TEA 系列只给索引特征）；[[ctf-reverse-xxtea-standard-delta-md5-brute-and-cross-construct]]（标准 XXTEA + 末字节爆破）；[[ctf-reverse-modified-xxtea-mx-rounds-4-plus-60-over-n]]（魔改 XXTEA MX 对照）；[[ctf-reverse-apk-java-modified-xtea-round-counter-xor-decrypt]]、[[ctf-reverse-modified-tea-custom-delta-little-endian-decrypt]]（魔改 XTEA/TEA）。
- 变体：delta 换成自定义值时按常数与移位聚类仍可认出 TEA 家族，但逆推要按实际 MX/轮数改；`num_rounds` 与 `6+52/n` 都可能被改成如 `4+60/n`、六十四轮等。
- 变体：出题常把密文藏在字节置换（check_index）、hex 反序、异或/大小端转换之后，需先按比较逻辑还原字数组；64 位块是否为 v[0]/v[1] 大端小端拼法也要核对。

## 检测与防御

- 分析侧：搜 `0x9E3779B9` / `0x61C88647`（-delta）或 4/5/11/3、5/2/3/4 移位簇 + `and 3` 可快速定位 TEA 家族加密函数；结合 `idiv` + `34h`/`add ecx,6` 识别 XXTEA 的 `6+52/n`。
- 出题/防护侧：不要直接硬编码标准算法 + 明文可打印答案；对关键常量或 MX 做魔改并叠加端序/置换包装，避免一搜常量即被标准脚本直接解出。
