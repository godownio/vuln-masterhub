---
id: ctf-reverse-qt-signal-activate-slot-enc-byte-ascii-bruteforce
title: Qt 授权校验定位：错误串→signal→activate(QMetaObject) 追到 license 校验 slot，逆出自链式 enc_byte(c,magic) 后按 0x20–0x7f 可打印集逐字节爆破，通过后 AES 解密资源 PNG 并从内存 dump
type: scenario
domain: ctf
path: ctf/reverse
technique: qt-signal-activate-slot-license-enc-byte-ascii-bruteforce
tags:
- ctf/reverse
- qt
- qmetaobject
- slot
- license
- bruteforce
- aes
- memory-dump
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1414
  verified_at: '2026-12-20T08:43:57+08:00'
  notes: 已对照原文题解核对：错误提示串定位→signal(0x40E0)→activate/QMetaObject 找 slot(0x6190)、enc_byte(c,magic) 三段旋转异或取反与 magic=~enc[i] 状态链、0x20..0x7f 逐字节枚举（首字节 enc_byte(fb,fb)==s[0]）、通过后 AES 解密 PNG 并从 Qt 对象内存 dump 均与原文一致；license 串与图片内容的 flag 未写入卡片；PoC 未复跑。
url: /docs/ctf/reverse/ctf-reverse-qt-signal-activate-slot-enc-byte-ascii-bruteforce/
draft: false
kb_aliases:
- Qt slot 函数定位
- QMetaObject activate 找 slot
- Qt license 校验逆向
- enc_byte 逐字节爆破
- Qt 资源 PNG 内存 dump
---

## 一句话结论

Qt 程序的 license 校验函数是信号触发的 slot：先搜授权错误提示串定位逻辑，再顺 signal 函数 → `activate` → QMetaObject 方法表找到实际被调用的校验 slot（可断在 activate 里跟 call，或自己解析 QMetaObject 数据）。slot 内做逐字节链式加密：`enc_byte(c, magic)` 比对密文，且下一字节的 `magic = ~enc[i]`（由上一密文字节确定）。由于输入限定可打印 ASCII，逐字节枚举 `0x20..0x7f` 使 `enc_byte(j, magic) == enc[i]` 即可还原 license 明文；输入正确后程序用 AES 解密内嵌 PNG，在解密后顺着 Qt 对象成员指针从内存 dump 出图片（flag）。

## 原理

- **Qt 信号槽与静态分析盲区**：signal 函数被调用时会走 `QObject::activate`/`QMetaObject::activate`，按 QMetaObject 里的方法表（信号/槽名、参数与索引）找到连接的 slot 再调用。因此静态交叉引用只能看到 signal 函数，校验函数不会以普通 `call` 出现。定位办法两种：(1) 在 `activate` 内下断，输入任意 license，跟到实际被调用的 slot（原文选此法，找到校验函数 fileoffset 0x6190，signal 在 0x40E0）；(2) 按 QMetaObject 的元数据自行解析 slot 地址。
- **自链式 enc_byte**（原文逆出的算法）：

```c
int enc_byte(char c, char magic) {
    char tmp = ((magic >> 2) | (magic << 6)) ^ 0xAE;   // ror 2 后 XOR 0xAE
    tmp = ((tmp << 5) | (tmp >> 3)) ^ 0x66;            // rol 5 后 XOR 0x66
    return c ^ ~((tmp >> 1) | (tmp << 7) | (c >> 4));  // 与 (ror1(tmp) | c>>4) 取反再异或
}
```

  每个字节参与一次 `enc_byte(c, magic)`，初值 `magic` 由首字节自身决定：`enc_byte(fb, fb) == s[0]`；随后 `magic = ~enc[i]`（当前密文字节取反），状态只依赖上一密文字节，形成确定性链。
- **为什么可打印集爆破成立**：明文限定可打印 ASCII（0x20..0x7f，95 个值），对每个密文字节 `enc[i]` 只需试 95 个候选 `j` 使 `enc_byte(j, magic) == enc[i]`；首字节先枚举 `fb∈0x20..0x7f` 满足 `enc_byte(fb, fb)==s[0]`，之后按链推进，逐字节 O(95) 还原整个 license。
- **通过后 AES 解密 PNG**：license 通过校验后才走到 AES 解密内嵌 PNG 的分支（错误时只提示不合法）。解密结果放在 Qt 对象（QImage/QPixmap 等）里；断在解密后，解引用对象里的数据指针找到像素缓冲即可 dump 出图像（图像内容即 flag）。

## 触发条件

- Qt 编写的授权/注册校验程序，校验 slot 由信号触发，用可枚举的逐字节链式加密比对可打印输入；
- 能调试目标二进制（有无符号均可通过 activate 跟到 slot）；
- 正确 license 后才会解密/释放关键资源（PNG 等）。

## 利用步骤

1. 在字符串里找授权相关错误提示（如 "This is a valid License"），定位引用它的函数→向上找发信号的 signal 函数（0x40E0）。
2. 在 QObject::activate / QMetaObject::activate 下断，输入任意 license，跟进到实际调用的校验 slot（0x6190）；或解析 QMetaObject 元数据直接找。
3. 逆出逐字节校验：`enc_byte(c, magic)` 与状态更新 `magic = ~enc[i]`，取出目标密文 `s[]`。
4. 枚举 `fb∈0x20..0x7f` 求 `enc_byte(fb, fb)==s[0]` 得首字节与初值；对后续每个 `enc[i]` 枚举 `j∈0x20..0x7f` 使 `enc_byte(j, magic)==enc[i]`，更新 `magic=~enc[i]`，得到 license 明文。
5. 输入该 license 通过校验，跟到 AES 解密 PNG 的位置；在内存中按 Qt 对象成员指针（可能多级解引用）找像素/字节缓冲并 dump 图片。

## PoC

```c
#include <stdio.h>
#include <string.h>

// 与原文 char 版 enc_byte 等价（只保留低 8 位，避免有符号移位歧义）
int enc_byte(unsigned char c, unsigned char magic) {
    unsigned char tmp = (unsigned char)(((magic >> 2) | (magic << 6)) ^ 0xAE);
    tmp = (unsigned char)(((tmp << 5) | (tmp >> 3)) ^ 0x66);
    return (unsigned char)(c ^ ~((tmp >> 1) | (unsigned char)(tmp << 7) | (c >> 4)));
}

int main(void) {
    unsigned char s[] = { /* 校验函数里的目标密文，0x00 结尾 */ };
    char res[0x100] = {0};
    unsigned char magic = 0;
    for (int fb = 0x20; fb < 0x7f; fb++)
        if (enc_byte(fb, fb) == s[0]) { magic = fb; break; }
    for (int i = 0; i < (int)strlen((char *)s); i++)
        for (int j = 0x20; j < 0x7f; j++)
            if (enc_byte(j, magic) == s[i]) {
                res[i] = j; magic = (unsigned char)~s[i]; break;  // 状态链：magic = ~enc[i]
            }
    puts(res);   // license 明文
    return 0;
}
```

说明：解出的 license 字符串与最终图片 flag 从略；PoC 按原文 C 代码整理，未在本机复跑。

## 变体与关联

- [[code-analysis-reverse-windows-qt-license-qlineedit-text-breakpoint]]：另一类 Qt license 逆向——断在 `QLineEdit::text` 回溯调用者直接读输入明文；本卡是信号/slot 定位 + 自链式逐字节爆破。
- [[code-analysis-reverse-windows-lz4-embedded-pe-rwx-memory-loader]]：Qt 对象/内存中解密载荷的同类内存 dump 思路。
- [[ctf-reverse-modified-rc4-bitmix-per-char-bruteforce]]、[[ctf-reverse-hidden-runtime-table-aes-sha256-bytewise-bruteforce]]：逐字节爆破还原校验串的同类卡。
- 变体：若明文不限可打印，可对每个字节枚举 0..255（状态链仍确定）；若 `magic` 依赖前一次加密内部状态，用已知明文/首字节自校验卡住初值再逐字节推进；也可直接解析 QMetaObject 的字符串表定位 slot 名。

## 检测与防御

- **出题/加固**：校验不要只靠可打印集上的单字节映射；加入长度/多轮/盐或由完整输入派生密钥；关键资源密钥由完整 license 派生（而非通过校验就解密）。
- **分析侧**：Qt 程序看不到对校验函数的直接调用时，优先断 `activate`/搜错误串；校验函数短且逐字节比对时可考虑逐字节爆破。
- **边界**：原文未写明平台与 Qt 版本；具体函数偏移/成员布局需按目标程序核对。
