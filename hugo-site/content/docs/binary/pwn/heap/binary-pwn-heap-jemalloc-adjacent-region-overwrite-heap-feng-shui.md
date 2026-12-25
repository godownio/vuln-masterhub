---
id: binary-pwn-heap-jemalloc-adjacent-region-overwrite-heap-feng-shui
title: jemalloc 相邻 region 覆盖与堆风水：同大小类 region 同 run 内连续且无内联元数据 → 溢出到相邻 victim region；批量分配补洞逼出新 run → 受控 victim 分配 → 隔一释放制造空洞 → 溢出对象落入空洞紧邻 victim
type: scenario
domain: binary
path: binary/pwn/heap
technique: jemalloc-adjacent-region-overwrite-heap-feng-shui
tags:
- pwn
- heap
- jemalloc
- heap-grooming
- heap-feng-shui
- adjacent-overwrite
- heap-overflow
- firefox
- victim-region
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1433
  verified_at: '2026-12-20T17:02:23+08:00'
  notes: 已对照原文 Exploitation Primitives（相邻区域覆盖）节核对：同大小类同 run 无内联元数据、批量分配补洞逼新 run→victim 分配→隔一释放→溢出落洞的流程与原文一致；原文无该原语独立 PoC，未复现
url: /docs/binary/pwn/heap/binary-pwn-heap-jemalloc-adjacent-region-overwrite-heap-feng-shui/
draft: false
kb_aliases:
- jemalloc 相邻 region 覆盖
- jemalloc heap feng shui
- jemalloc 堆风水
- jemalloc 相邻溢出
- 无内联元数据溢出
- jemalloc 隔一释放空洞
- jemalloc adjacent region overwrite
---

## 一句话结论

jemalloc 把同一大小类的 regions 连续放进同一个 run，且同 run 内 region 之间**没有内联 metadata**：只要把可溢出的对象和 victim 对象（如带函数指针的结构）安排在同一 run 相邻位置，就能从前者溢出改写后者。原文的布置流程（堆风水）是：① 先做大量该大小的分配，覆盖现有 runs 的空闲槽（洞）并逼出新的、分配有序的新 run；② 做一批受控的 victim 分配；③ 在最后一批 victim 里**隔一个释放一个**，制造与 victim 相邻的空洞；④ 触发堆溢出——jemalloc 会把溢出对象放进这些空洞里，于是溢出正好写到相邻 victim 上。

## 原理

- **相邻堆项目损坏的主思想**：分配器把用户内存连续放置、且不需要额外数据分隔。**同大小类的 jemalloc regions 属于同一个 bin；如果又落在同一个 run 里，则它们之间没有内联 metadata**。因此可把想破坏的 object/structure 和要溢出的易受攻击 object 放同一 run 相邻位置——唯一要求是两者大小相同（进同一大小类）。
- **Heap Feng Shui（原文所说的“堆风水”）**：在浏览器语境下，“堆风水”指用分配/释放策略把 jemalloc 堆排成**可预测状态**，这样既能利用邻近 region 覆盖，也能利用 UAF（释放后让攻击者的数据占回释放槽，再被错误使用）。
- **原文的布置算法（原文引用的早期 JS 堆溢出工作）**：一般事先不知道目标大小类 runs 的状态，所以：
  1. 做大量该大小的分配，希望填满现有 runs 里的孔（空闲 regions）并拿到新的 run；接下来一系列分配就会落在这个新 run 里，因而有序且在内存中连续。
  2. 做一批由攻击者控制的分配——这些是选定的 victim object/structure（如带函数指针的结构）。
  3. 在最后一批受控 victim 分配中，**每两个释放一个**（隔一个释放一个），在该大小类的 run 里、victim 对象之间制造空洞。
  4. 触发堆溢出：由于状态已排好，jemalloc 会把易受攻击的对象放进 run 的空洞里，溢出的数据落到相邻的 victim 上。
- **效果**：victim region 通常是能帮助实现任意代码执行的字段（原文：例如函数指针）；覆盖后即可利用。

## 触发条件

- 目标使用 jemalloc（Firefox 的 Windows/macOS/Linux 版本等），且攻击者能控制堆分配/释放的大小与时机（如浏览器里的 JS 分配）。
- 存在一个可溢出的对象（堆溢出 / 越界写），且该对象与 victim 位于同一大小类（同大小才能进同一 run 相邻）。
- 同大小类能分配到新的 run（分配量足够把旧 run 填满）。

## 利用步骤

1. 确定目标大小类（victim 对象大小向 jemalloc size class 取整）。
2. 大量分配该大小，覆盖旧 runs 的洞并逼出新的有序 run。
3. 控制一批分配作为 victim（带函数指针/长度等的结构）。
4. 隔一个释放一个 victim，制造与剩余 victim 相邻的空洞。
5. 触发溢出：易受攻击对象被放入空洞，溢出数据覆盖相邻 victim。
6. 按 victim 的类型实现利用（改函数指针等；原文在 Firefox 案例里配 JavaScript 堆喷，见关联卡）。

## PoC

无独立 PoC（原文 Primitive 节为文字步骤；Firefox 案例研究给出的 JavaScript `jemalloc_spray` 堆喷代码见 [[binary-pwn-browser-firefox-jemalloc-heap-spray-unescape-array-random-padding-gc]]）。

## 变体与关联

- [[binary-pwn-heap-jemalloc-architecture-chunk-arena-run-region-bin-internals]]：chunk/run/region/bin 结构（本卡前置）。
- [[binary-pwn-heap-jemalloc-run-header-corruption-malloc-previous-run]]：溢出发生在 run 最后一项时改打下一个 run 的头部。
- [[binary-pwn-heap-jemalloc-chunk-header-corruption-new-arena-overlap]]：溢出打在 chunk 头（arena 边界）。
- [[binary-pwn-browser-firefox-jemalloc-heap-spray-unescape-array-random-padding-gc]]：Firefox 的 jemalloc_spray（unescape 串+数组+随机 padding+GC）演示受控分配/释放。
- [[binary-pwn-browser-firefox-mozjemalloc-formdata-heap-grooming]]：较新 Firefox mozjemalloc 用 FormData 做任意大小分配/释放的现代堆布局案例。
- [[binary-pwn-heap-jemalloc-free-anywhere-in-chunk-whole-chunk-free-overlap]]：jemalloc 无 chunk 头、块内任意地址 free 掉整块的另一利用面。
- 变体：同 run 无内联元数据也意味着“溢出不会先踩到 chunk 头”；victim 选函数指针/C++ vptr/缓冲区长度等（原文列举 C++ VPTR、函数指针、缓冲区大小）。

## 检测与防御

- 分配器/浏览器缓解：现代 Firefox 的 mozjemalloc 使用 size class 与 run recycling，并对堆喷有随机化缓解；原文的 JS 堆喷用随机 padding 也是为了绕过这些缓解。
- 检测/研究：用 GDB 脚本（如 unmask_jemalloc 的 jechunks/jeruns/jeregions）观察 run 布局与空洞；利用成功率依赖堆状态可预测性。
