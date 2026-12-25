---
id: binary-pwn-browser-ie-oleaut32-appdata-bins-plunger-flushcache
title: OLEAUT32 APP_DATA 的 BSTR 缓存（4 bin×6 条）与 plunger 清缓存：6 块最大尺寸块挤掉小缓存块，让 BSTR 分配/释放真正落到 HeapAlloc/HeapFree
type: scenario
domain: binary
path: binary/pwn/browser
technique: oleaut32-appdata-bins-plunger-flushcache
tags:
- browser
- ie
- jscript
- oleaut32
- bstr
- heap
- heap-grooming
- allocator-cache
- windows
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1474
  verified_at: '2026-12-21T14:57:15+08:00'
  notes: 已对照原文 APP_DATA 反编译逻辑核对：4 个 bin（1-32/33-64/65-256/257-32768）各 6 条；AllocCachedMem 命中 bin[i].size>=size 即复用否则 HeapAlloc；FreeCachedMem 超 32768 直接 HeapFree、有空位存入、否则 min_size<size 时 HeapFree 最小块并替换，均与原文一致；plunger flushCache 每 bin 6 个 32/64/256/32768 块及边界限制与原文一致；dedup 仅自匹配，related 仅同文章卡。未验证点：未复现。
url: /docs/binary/pwn/browser/binary-pwn-browser-ie-oleaut32-appdata-bins-plunger-flushcache/
draft: false
kb_aliases:
- OLEAUT32 BSTR 缓存
- APP_DATA bin
- AllocCachedMem FreeCachedMem
- plunger 技术
- flushCache
- BSTR 缓存清空
- 32/64/256/32768 块
- HeapLib plunger
---

## 一句话结论

IE 的 BSTR 内存由 OLEAUT32 的 `APP_DATA` 缓存分配器管理：4 个 bin（1–32、33–64、65–256、257–32768 字节）各缓存 6 个空闲块，`SysAllocString`/`SysFreeString` 会优先复用或暂存于缓存而不是直接操作进程堆；用 plunger 技术——每个 bin 持有 6 个该 bin 最大尺寸的块（32/64/256/32768 字节）来挤掉缓存里所有更小的块，再把它们取走——即可清空缓存，使下一次字符串分配确定性地走 `HeapAlloc`、目标释放块被真正 `HeapFree`。

## 原理

- **缓存结构**：`APP_DATA` 内有 4 个 `CacheEntry[6]`（`{size, ptr}`）：`bin_1_32`、`bin_33_64`、`bin_65_256`、`bin_257_32768`。每个 bin 最多 6 块。
- **分配路径 `AllocCachedMem(size)`**：按大小选 bin，遍历 6 条；若 `bin[i].size >= size` 就置 `size=0` 并返回 `bin[i].ptr`（复用缓存，不碰系统堆）；找不到才 `HeapAlloc(GetProcessHeap(), 0, size)`。
- **释放路径 `FreeCachedMem(ptr)`**：`HeapSize` 取块大小；`size > 32768` 直接 `HeapFree`（永不缓存）。否则选 bin：有空条目就存入；若该 `ptr` 已在缓存则直接返回；否则找最小 entry，若 `min_size < size` 就 `HeapFree` 掉该最小块并用当前块替换它（把缓存里更小的块挤出去）；否则 `HeapFree(ptr)` 直接把当前块还给系统堆。
- **为什么要清缓存**：JS 的分配/释放不等于系统堆的分配/释放；不控制缓存就无法确定某块是否被复用、某次释放是否真的落地。
- **plunger 技术**：每个 bin 只容 6 块，且替换规则是「新块比缓存里最小块更大时挤掉最小块」。分配并持有每个 bin 最大尺寸的 6 个块（32、64、256、32768 各 6 个）；这些块被释放进缓存时会把 bin 里所有更小的块逐一 `HeapFree` 掉；再把这 6×4 个块重新分配出来（从缓存取走，条目标 `size=0`），4 个 bin 清空。此后下一次 BSTR 分配必走 `HeapAlloc`。
- **局限**：块大小必须是 16 的倍数且不能正好是 32、64、256、32768——否则无法满足 `min_size < size` 的挤出条件，plunger 块会被直接释放或无法按预期挤出。

## 触发条件

- IE/JScript 字符串分配/释放（BSTR，经 OLEAUT32）；原文所述堆操控函数适用于 Windows 2000/XP/2003（Vista 之后分配器差异大）。
- 需要知道目标块尺寸属于哪个 bin；目标尺寸不能是 bin 边界值 32/64/256/32768。

## 利用步骤

1. 每次布局前调用 `flushCache()`：先丢弃旧 plunger 引用并 `CollectGarbage()`（让旧 plunger 块进入缓存、挤出更小的缓存块）。
2. 重新分配每 bin 6 个最大块：`alloc(32)`、`alloc(64)`、`alloc(256)`、`alloc(32768)` 各 6 个（从缓存取走，置空 bin）。
3. 此时缓存为空：接下来 `alloc(bytes)` 走 `HeapAlloc`，确定落在系统堆。
4. 需要让某块真正 `HeapFree` 时：把目标字符串释放进缓存后，再做一轮 plunger 释放使其被最大块挤出（`min_size < size` 成立）而 `HeapFree`。

## PoC

原文 `flushCache()`（基于 `alloc(bytes) = padding.substr(0,(bytes-6)/2)`）：

```javascript
var plunger = new Array();

// 刷新 OLEAUT32 缓存：把缓存里的小块挤出到 HeapFree，并清空缓存
function flushCache()
{
    plunger = null;          // 旧 plunger 释放进缓存，挤掉所有更小的缓存块
    CollectGarbage();
    plunger = new Array();
    for (var i = 0; i < 6; i++)
    {
        plunger.push(alloc(32));
        plunger.push(alloc(64));
        plunger.push(alloc(256));
        plunger.push(alloc(32768));   // 每 bin 6 个最大块，从缓存取走并置空
    }
}

flushCache();            // 分配前清空缓存
alloc_str(0x200);        // 此时 0x200 字节分配走 HeapAlloc
free_str();
flushCache();            // 释放并清缓存
```

`APP_DATA` 分配/释放（原文反编译摘要）：

```c
class APP_DATA {
    CacheEntry bin_1_32[6];        // 1..32 字节
    CacheEntry bin_33_64[6];       // 33..64
    CacheEntry bin_65_256[6];      // 65..256
    CacheEntry bin_257_32768[6];   // 257..32768
};
// alloc: 命中 bin[i].size >= size 则复用并置 0，否则 HeapAlloc
// free : size>32768 直接 HeapFree；否则存入空位，或 min_size<size 时 HeapFree 最小块并用本块替换
```

## 变体与关联

- 同文章：[[binary-pwn-browser-ie-jscript-bstr-substr-arb-block-alloc-collectgarbage-free]]（BSTR 分配/GC 释放原语）、[[binary-pwn-browser-ie-heap-defragment-freelist-noncoalesced-holes]]、[[binary-pwn-browser-ie-lookaside-head-fake-vtable-jmpecx-shellcode]]、[[binary-pwn-browser-ie-cve-2006-4777-directanimation-keyframe-int-overflow-fakeobj-vtable-shellcode]]。
- 变体：用任意 6 个「恰好小于 bin 上限且大于缓存中现有块」的块做 plunger；>32768 的块永不进缓存，可绕过缓存直接操作系统堆；不同 Windows 版本的 `APP_DATA` 字段/阈值需复核。
- 边界：尺寸等于 32/64/256/32768 的块会被直接释放或无法挤出小块；Windows Vista 之后的堆分配器行为不同。

## 检测与防御

- 检测：页面脚本成组分配大小恰为 32/64/256/32768 字节的字符串（每轮各 6 个，且反复 `CollectGarbage`）；`heapLib`/`flushCache` 类特征；大量短生命周期的边界大小字符串。
- 防御：加固浏览器（把脚本字符串放入独立堆、避免 JS 直接操纵进程堆）；限制页面可分配内存与 GC 频率；对异常分配模式做静态/行为检测。
