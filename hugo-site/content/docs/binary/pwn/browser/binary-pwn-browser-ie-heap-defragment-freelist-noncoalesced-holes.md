---
id: binary-pwn-browser-ie-heap-defragment-freelist-noncoalesced-holes
title: IE 堆碎片整理 + freeList 空洞：大量 0x2010 分配填满碎片后，三连块只释放中间块避免合并，让下一次同尺寸分配复用含受控数据的块
type: scenario
domain: binary
path: binary/pwn/browser
technique: ie-heap-defragment-freelist-noncoalesced-holes
tags:
- browser
- ie
- jscript
- heap
- heap-grooming
- freelist
- coalescing
- windows
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1474
  verified_at: '2026-12-21T14:57:21+08:00'
  notes: 已对照原文核对：用大量同目标尺寸块（0x2010）填满堆碎片；三连块只释放带 tag 的中间块避免与空闲块合并；再次同尺寸分配复用含受控数据的块；原文 freeList（0x2020）与 CVE-2006-4777 利用中的 fakeObjectChunk 空洞用法一致；小于 1024 字节需先处理 lookaside 与原文一致；原文未给版本区间；dedup 仅自匹配，内核池挖洞候选非同链。未验证点：未复现。
url: /docs/binary/pwn/browser/binary-pwn-browser-ie-heap-defragment-freelist-noncoalesced-holes/
draft: false
kb_aliases:
- IE 堆碎片整理
- freeList 空洞
- 三连块 释放中间块
- 堆风水 碎片整理
- heapLib freeList
- 0x2020 空洞布置
- heap defragmentation
---

## 一句话结论

在 IE 默认进程堆上做确定性布局前，先用大量与目标同尺寸的块（如 0x2010）分配把堆里的碎片空隙填满，让后续分配从堆尾顺序给出；需要给后续分配留「带受控数据的空洞」时，分配三个相邻的同尺寸块后只释放中间那块（两侧占位阻止空闲块合并），下次同尺寸分配就会复用这个空洞并保留其中的数据（原文 `heap.freeList()` 封装）。

## 原理

- **碎片问题**：堆上已有杂乱的已分配/空闲块时，同样的分配序列不一定落在同一位置。分配大量目标尺寸的块把堆内零碎空闲区填满，之后的同尺寸分配就会从堆尾连续给出，行为等同空堆。
- **合并问题**：系统堆空闲块若与相邻空闲块相接会被合并成更大的块，下次同尺寸分配未必拿到这一块、原数据也可能被改。所以采用三连块：`alloc(S)`、`alloc(S, "tag")`、`alloc(S)` 连续分配三块，只释放中间带 tag 的块；两侧仍被占用，中间块不能与空闲块合并，留在该大小类的空闲链中。
- **复用**：再分配 S 时堆管理器从空闲链取回中间块，不清零内容，之前写入的数据保留——可用来在漏洞分配前预置数据（如假对象指针）。
- **与 lookaside 的关系**：块小于 1024 字节时释放会先进 lookaside（快表），所以做小尺寸空洞前要先把 lookaside 填满/处理掉（见关联卡），否则块进不了普通空闲链。
- 原文实测：碎片整理尺寸 0x2010（0x200c 按 8 字节对齐），freeList 用 0x2020。

## 触发条件

- IE 中已有任意大小字符串分配/释放原语（本卡用 heapLib 之类封装或手写 BSTR 分配）。
- 目标尺寸 ≥ 1024（否则要走 lookaside 处理），且按 8/16 字节对齐。
- 堆上已有未知碎片时先做碎片整理；若堆本身是空的则整理步骤可省。

## 利用步骤

1. 碎片整理：循环分配 1000 个 0x2010 字节块（全部持有不释放），把堆中碎片空隙填满。
2. 造三连块：连续 `alloc(0x2020)` 三次，给中间那块打标签（如 `"freeList"`）。
3. 释放中间块：`free("freeList")`（或直接调用 `heap.freeList(0x2020)`）。
4. 后续触发漏洞，使漏洞对象申请同尺寸（0x2020）的块并复用该空洞，即可拿到预先写入的数据。

## PoC

```javascript
// 1) 用大量目标尺寸块把堆碎片填满
for (var i = 0; i < 1000; i++)
    heap.alloc(0x2010);

// 2) 三连块，中间块打标签
heap.alloc(0x2020);
heap.alloc(0x2020, "freeList");
heap.alloc(0x2020);

// 3) 只释放中间块，两侧占位避免合并
heap.free("freeList");

// 或使用库函数：heap.freeList(0x2020);  // 默认为 1 块
```

含数据的空洞（原文 CVE-2006-4777 利用中的用法）：

```javascript
// 先释放两块 0x2020 空洞，内容在偏移 0x200c 处放 4 字节假对象指针
heap.freeList(fakeObjectChunk, 2);
// 之后 KeyFrame 分配的 0x200c 缓冲区会复用这两个空洞
```

## 变体与关联

- 同文章：[[binary-pwn-browser-ie-jscript-bstr-substr-arb-block-alloc-collectgarbage-free]]、[[binary-pwn-browser-ie-oleaut32-appdata-bins-plunger-flushcache]]、[[binary-pwn-browser-ie-lookaside-head-fake-vtable-jmpecx-shellcode]]、[[binary-pwn-browser-ie-cve-2006-4777-directanimation-keyframe-int-overflow-fakeobj-vtable-shellcode]]。
- 关联已有卡：[[binary-pwn-browser-ie-cve-2012-4792-cbutton-uaf-default-element-heap-placeholder-rop]]（GC 后同尺寸字符串回占刚释放的块）、[[binary-pwn-browser-ie-cve-2012-1876-ctablelayout-col-span-heap-overflow-bstr-length-leak-vftable-rop]]（BSTR 堆风水）。
- 变体：对任意目标尺寸做「填充 + 三连块」；用 count 一次打多个连续空洞；块内容用 `heap.addr()` 写入指针。
- 边界：<1024 的尺寸先受 lookaside 影响；Vista 及以后分配器/低碎片堆行为不同；碎片整理本身消耗内存。

## 检测与防御

- 检测：页面出现上千次同尺寸字符串分配与周期性只释放 1/3 的模式；`heap.alloc`/`freeList` 特征；堆块内容大段 `0x41 0x00` 重复中夹指针。
- 防御：堆隔离/独立堆；随机化分配器（增加分配位置不确定性）；限制单页面可分配内存；检测批量同尺寸分配与 GC。
