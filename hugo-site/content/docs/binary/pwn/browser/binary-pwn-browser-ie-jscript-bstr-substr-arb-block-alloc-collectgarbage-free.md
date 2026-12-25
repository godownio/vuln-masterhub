---
id: binary-pwn-browser-ie-jscript-bstr-substr-arb-block-alloc-collectgarbage-free
title: IE JScript 用 BSTR 字符串在默认进程堆任意大小分配/释放：substr 生成 len*2+6 字节块，去引用后 CollectGarbage() 经 SysFreeString 回收，MSHTML/JScript/ActiveX 共用同一进程堆
type: scenario
domain: binary
path: binary/pwn/browser
technique: ie-jscript-bstr-substr-arb-block-alloc-collectgarbage-free
tags:
- browser
- ie
- jscript
- heap
- heap-grooming
- bstr
- garbage-collection
- windows
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1474
  verified_at: '2026-12-21T14:57:09+08:00'
  notes: 已对照原文与图02/03核对：BSTR 布局为 4 字节长度+UTF-16 len*2+2 字节 NUL，bytes=len*2+6；用 substr 按 (bytes-6)/2 长度生成新串做任意大小分配；置空引用后 CollectGarbage 触发 GC，经 SysFreeString→APP_DATA::FreeCachedMem→RtlFreeHeap 释放（图03 调用栈一致）；MSHTML/JScript 字符串/ActiveX 共用默认进程堆与原文一致；原文未给受影响版本区间，Vista 后分配器差异已注明；dedup 仅自匹配，相关 IE 漏洞卡非同链。未验证点：未在 IE 环境复现。
url: /docs/binary/pwn/browser/binary-pwn-browser-ie-jscript-bstr-substr-arb-block-alloc-collectgarbage-free/
draft: false
kb_aliases:
- BSTR 任意块分配
- substr 堆分配
- CollectGarbage 释放堆块
- JavaScript 操控 IE 进程堆
- IE 堆风水字符串分配
- MSHTML/JScript/ActiveX 共享默认进程堆
- BSTR len*2+6
- SysFreeString GC 释放
---

## 一句话结论

IE 中 JScript 字符串的数据以 BSTR 形式存放，由 OLEAUT32 经 `SysAllocString` 从默认进程堆分配，而 MSHTML 的 DOM/页面内存、多数 ActiveX 控件内存也用同一个默认进程堆。页面脚本用 `padding.substr(0,(bytes-6)/2)` 即可按任意指定大小分配已填充的堆块，把引用置空后调用 `CollectGarbage()` 经 `SysFreeString` 把块释放——这是 IE 堆布局操控（堆风水）的分配/释放基础原语。

## 原理

- **组件共享默认进程堆**：IE 里负责页面与 DHTML 内存的 MSHTML.DLL、管理脚本对象的 JSCRIPT.DLL（对象走专用堆，字符串除外）以及多数 ActiveX 控件，都从默认进程堆分配。JS 对字符串的分配/释放操作的是同一张堆，因此能改变后续 MSHTML/ActiveX 漏洞对象的堆布局。
- **BSTR 内存布局**：`[4 字节字节长度][UTF-16 字符串数据 len*2 字节][2 字节 NUL]`。所以 `bytes = len*2 + 6`，反过来 `len = (bytes-6)/2`。
- **字面量赋值不产生新块**：`var s = "AAAA"` 不拷贝新串；`substr(...)`、字符串拼接才会生成新字符串并分配新 BSTR（原文示例：`str1.substr(0,10)` 分配 10 字符新串，`str1 + str2` 分配 20 字符新串）。
- **用填充串控制内容**：先把 `"AAAA"` 自倍增成足够长的填充串，再 substr 截取 `(bytes-6)/2` 长度，就得到 `bytes` 字节、内容可预知（0x41 0x00 重复）的新块。
- **释放要触发 GC**：JScript 用 mark-and-sweep 垃圾回收；字符串对象被回收时经 `OLEAUT32!SysFreeString` 释放（原文调用栈：`jscript!JsCollectGarbage → GcContext::Collect → GcContext::Reclaim → GcAlloc::ReclaimGarbage → VAR::Clear → OLEAUT32!VariantClear → OLEAUT32!SysFreeString → APP_DATA::FreeCachedMem → RtlFreeHeap`）。要把字符串保存在函数外的全局变量，置空后调用 IE 提供的 `CollectGarbage()` 强制回收；若字符串只在函数局部，回收时机不可控。
- **受缓存层影响**：`SysFreeString` 并不总是直接 `HeapFree`，OLEAUT32 的 APP_DATA 分配器会先走 4 个 bin×6 条的 BSTR 缓存（见关联卡）；本卡提供「能分配、能释放」的原语，确定性布局还要配合缓存清空（plunger）、碎片整理与 lookaside 操作。

## 触发条件

- IE 中页面可执行 JavaScript（`CollectGarbage()` 可用）。
- `bytes ≥ 6` 且 `(bytes-6)` 为偶数才能用 `substr` 精确得到目标字节数；交给堆管理器的尺寸还会按对齐要求取整（8 字节对齐，lib 侧再按 16 字节倍数取块）。
- 原文的整套堆操控手法针对 Windows 2000/XP/2003 的堆分配器（原文明确说明 Vista 的堆分配器差异大，相关堆操控函数不适用）。

## 利用步骤

1. 生成填充串：`padding = "AAAA"; while (padding.length < MAX) padding += padding;`。
2. `alloc(bytes)`：`return padding.substr(0, (bytes-6)/2);` —— 得到 `bytes` 字节块。
3. 需要长期占位时把返回串存入全局数组/变量；需要释放时把引用清空再 `CollectGarbage()`。
4. 结合 OLEAUT32 缓存、碎片整理、lookaside 等手法，把目标大小的块/空洞放到可预测位置，再触发漏洞对象的分配或虚调用。

## PoC

```javascript
var padding = "AAAA";
while (padding.length < 0x10000)
    padding = padding + padding;              // 构造可倍增的填充串

// 分配 bytes 字节的 BSTR 块（len = (bytes-6)/2）
function alloc(bytes) {
    return padding.substr(0, (bytes - 6) / 2);
}

var str;
function alloc_str(bytes) {
    str = padding.substr(0, (bytes - 6) / 2); // 分配到函数外，避免被提前回收
}
function free_str() {
    str = null;
    CollectGarbage();                        // 强制 GC → SysFreeString → 释放堆块
}

alloc_str(0x10000);                          // 分配 64KB 块
free_str();                                  // 释放该块
```

## 变体与关联

- 同文章后续手法：[[binary-pwn-browser-ie-oleaut32-appdata-bins-plunger-flushcache]]（BSTR 缓存与 plunger）、[[binary-pwn-browser-ie-heap-defragment-freelist-noncoalesced-holes]]（碎片整理 + freeList 空洞）、[[binary-pwn-browser-ie-lookaside-head-fake-vtable-jmpecx-shellcode]]（lookaside 伪造对象/虚表）、[[binary-pwn-browser-ie-cve-2006-4777-directanimation-keyframe-int-overflow-fakeobj-vtable-shellcode]]（完整利用链）。
- 关联已有卡：[[binary-pwn-browser-ie-cve-2012-4792-cbutton-uaf-default-element-heap-placeholder-rop]]（`CollectGarbage()` 释放 CButton 后用 className/title 字符串回占 0x58 块）、[[binary-pwn-browser-ie-cve-2012-1876-ctablelayout-col-span-heap-overflow-bstr-length-leak-vftable-rop]]（BSTR 0x100 字符串做堆风水与长度泄漏）、[[binary-pwn-browser-ie-ms06-055-vml-vgx-shadetype-text-stack-overflow-heapspray-0c0c0c0c]]（大字符串堆喷）。
- 变体：用 `Array.join`/`String.fromCharCode` 构造指定内容的长串；`heap.addr()` 把 32 位地址转成 4 字节字符串嵌入块中；不同版本 IE/堆分配器需重新校准。
- 边界：`str` 必须是全局/外层引用，否则 GC 收不到；单串受引擎长度上限限制；大块分配会消耗内存，全地址空间堆喷射式的覆盖可靠性差（原文动机即为此）。

## 检测与防御

- 检测：页面脚本出现 `while (s.length < ...) s += s` 式倍增、循环 `substr(0, n)` 产生大量同长度字符串、频繁调用 `CollectGarbage()`；脚本标记中的 `heapLib`/`heap.alloc` 特征；IE 进程堆上大量 `0x41 0x00` 重复的块。
- 防御：升级 IE/启用带堆隔离的新平台（把脚本字符串放入专用堆，使 JS 无法直接操纵 MSHTML/ActiveX 所用的堆）；限制页面可用的脚本堆上限；网关/浏览器扩展检测批量堆分配与 GC 模式。
