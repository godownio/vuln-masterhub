---
id: code-analysis-vuln-discovery-strcpy-overlap-sse2-block-copy
title: strcpy 源/目标重叠的未定义行为：glibc SSE2 实现按块复制读入已覆盖字节，字符串左移产生重复/错位数据并可放大为越界
type: scenario
domain: code-analysis
path: code-analysis/vuln-discovery/pattern
technique: strcpy-overlap-sse2-block-copy-corruption
tags:
- c
- glibc
- strcpy
- overlapping
- sse2
- undefined-behavior
- code-audit
- pwn
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1258
  verified_at: '2026-12-14T16:24:04+08:00'
  notes: 已对照原文核对（原文无图片，img 目录为空）：strcpy 源/目标重叠属未定义行为、glibc __strcpy_sse2 按 movlpd 块复制且第二次 [ecx+6] 读入已覆盖字节、实测 0123456789ABCD 左移得 123456889ABCD、案例中重复 Ace 牌把分数推到 16800 使 index=score/1000=16 越界泄露栈与程序基址并 ROP、patch 为逐字节上限 52 的 strncpy 等价实现，均与原文一致。卡片标题/别名/正文已不含比赛名（出处仅在 staging notes）。原文未标注受影响版本（glibc 2.23 为题目环境），未设 affected_versions。dedup 除自身外均 new，dup-scan 无涉及 pair。未执行文中 PoC。
url: /docs/code-analysis/vuln-discovery/pattern/code-analysis-vuln-discovery-strcpy-overlap-sse2-block-copy/
draft: false
kb_aliases:
- strcpy 重叠
- strcpy(buf, buf+1)
- 字符串左移未定义行为
- SSE2 strcpy 块复制
- movlpd 重叠复制
- memmove 替代 strcpy
---

## 一句话结论

`strcpy(dst, src)` 要求源与目标不重叠，重叠属于未定义行为；glibc 的 SSE2 优化实现会按 8/16 字节块成对读写，当程序用 `strcpy(buf, buf+1)` 这类重叠操作做字符串左移时，后一次块加载会读到已被前一次块存储覆盖的字节，产生重复/错位数据（原文示例 `0123456789ABCD` 左移后得到 `123456889ABCD` 而非 `123456789ABCD`），依赖该字符串的计数/长度/下标逻辑可被放大成越界；重叠移动必须改用 memmove 或逐字节实现。

## 原理

- **strcpy 的重叠约束**：C 标准规定 `strcpy` 的源与目标不得重叠（包括部分重叠），重叠时行为未定义；正确做法是 `memmove` 或显式逐字节复制。
- **glibc 的块复制实现**：为性能，`__strcpy_sse2` 先做地址对齐，再按 8/16 字节块用 `movlpd` 等 SSE 指令整块加载/存储；字符串长度和源地址对齐不同会走不同分支，某些分支一次复制两个重叠的 qword。
- **重叠时为什么会出错**：以 `dst = src - 1`（左移一位）为例，第一次 `movlpd xmm0, [ecx]` 读入 `src[0..7]` 并写到 `dst[0..7]`，即 `src[-1..6]`；第二次 `movlpd xmm0, [ecx+6]` 再读 `src[6..13]` 时，`src[6]` 已被第一次存储改写为 `src[7]` 的值，于是复制结果把该字节重复，输出与逐字节左移不同。
- **原文实测**：`unsigned char buf[0x100] = "0123456789ABCD"; strcpy(buf, buf + 1);` 预期 `123456789ABCD`，实际得到 `123456889ABCD`（出现重复字节）；反汇编中可见 `cmp [ecx+13],0` / `cmp [ecx+14],0` 分支后 `movlpd xmm0,[ecx]; movlpd [edx],xmm0; movlpd xmm0,[ecx+6]; movlpd [edx+6],xmm0` 的两次块复制。
- **危害放大**：程序若把该字符串当作集合/手牌/计数来源，重复字节可能被解析成重复元素，使计数或分数超过设计上限；原文案例中重复的 Ace of Spades 把分数推到 16800，`index = score / 1000 = 16` 越过栈上数组，`read(0, buf[index], 0x20)` 写到 saved ebp 附近，先泄露栈与程序基址再布置 ROP。
- **为什么审计要关注**：`strcpy(p, p+1)` 常被当作“删除首字符/左移”的简便写法，语法与常规用法无异，测试若只看最终字符串是否“像预期”容易漏掉个别字节的重复；其效果依赖 glibc 版本、CPU 特性和编译器是否内联，属于典型的不可移植未定义行为。
- **修复原理**：用 `memmove(dst, src, len)` 处理重叠；或自实现逐字节循环并加长度上限（原文 patch 用逐字节复制且最多 52 字节的等价 `strncpy` 实现）。

## 触发条件

- C/C++ 代码使用 `strcpy`（或 `memcpy`）对同一缓冲区内的重叠区域做移动，典型如 `strcpy(buf, buf+1)` 删除首字符。
- 运行环境为 glibc 的向量化实现（SSE2/AVX），长度与对齐落在会读入已覆盖字节的分支。
- 程序后续依赖该字符串内容做元素计数、长度判断、数组下标或分数计算。

## 利用步骤

1. 代码审计/逆向时搜索 `strcpy(dst, dst+n)`、`strcpy(p, p+1)`、`memcpy` 重叠调用，以及“删除首字符/前移”自实现。
2. 用最小程序验证：准备已知字符串，分别执行 `strcpy(buf, buf+1)` 与 `memmove(buf, buf+1, len)`，比较结果，确认出现重复/错位字节。
3. 跟踪该字符串在业务中的作用（牌堆、令牌列表、白名单、计数），评估重复元素能否被放大为计数/分数/长度超限。
4. 原文案例：利用重复牌把分数推到 16800，使 `score/1000 = 16` 越界访问栈上数组，泄露 saved ebp 与程序基址，再借 `read(0, buf[index], 0x20)` 写入 ROP 链拿 shell。
5. 修复：重叠移动一律改 `memmove` 或逐字节循环并限制长度；补充覆盖左移/删除首字符场景的单元测试。

## PoC

```c
// gcc -m32 main.c
#include <stdio.h>
#include <string.h>

int main()
{
    unsigned char buf[0x100] = "0123456789ABCD";
    strcpy(buf, buf + 1);   // 源 = 目标 + 1，重叠
    puts(buf);              // 预期 123456789ABCD；glibc SSE2 实测 123456889ABCD
    return 0;
}
```

```asm
; glibc __strcpy_sse2 关键分支（原文反汇编）
cmp     byte ptr [ecx+13], 0
jz      loc_865F0
cmp     byte ptr [ecx+14], 0
jz      loc_86610

loc_865F0:
movlpd  xmm0, qword ptr [ecx]
movlpd  qword ptr [edx], xmm0
movlpd  xmm0, qword ptr [ecx+6]   ; 读取区域与上一次写入重叠
movlpd  qword ptr [edx+6], xmm0
mov     eax, edx
retn
```

## 变体与关联

- 变体：`memcpy` 重叠同样是未定义行为；编译器可能把 `strcpy` 内联为逐字节循环或调用其它实现，不同 glibc/CPU 下表现可能不同，但都不可依赖。
- 变体：向右重叠（`dst = src + 1`）时块复制读到的也可能是已覆盖字节，方向与长度不同会得到不同错误结果。
- 关联：原文另一题的 glibc 2.23 off-by-one 堆链（字段标志位未清零导致 Edit 多读 1 字节）与 [[binary-pwn-heap-glibc223-offbyone-size-extend-overlap-metadata-ptr-freehook]] 属同一利用类，未另建卡；strcpy 溢出类见 [[binary-pwn-heap-pointer-field-overwrite-arbitrary-write-got]]。
- 边界：编译器内联为逐字节实现或平台使用非 SSE2 实现时，具体错误字节可能不同；只影响依赖复制结果的逻辑，不直接造成内存破坏。

## 检测与防御

- 检测：审计搜索 `strcpy` 同缓冲偏移调用与“左移/删首字符”写法；ASan/Valgrind 可报告重叠复制；单元测试覆盖字符串前移场景并逐字节比对。
- 防御：重叠内存移动统一使用 `memmove`；或自实现带长度上限的逐字节复制；代码规范禁止把 `strcpy`/`memcpy` 用于重叠区域；关键计数/索引逻辑对元素重复做去重与上限校验。
