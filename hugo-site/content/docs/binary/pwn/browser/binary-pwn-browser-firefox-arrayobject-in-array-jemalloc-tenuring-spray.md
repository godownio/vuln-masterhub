---
id: binary-pwn-browser-firefox-arrayobject-in-array-jemalloc-tenuring-spray
title: Firefox GGC 下 ArrayObject 套 ArrayObject 堆喷：container 晋升时 moveElementsToTenured 把 ObjectElements 头与 30 个 jsval 槽整块搬入 jemalloc 256 大小类，数组元数据与数据相邻
type: scenario
domain: binary
path: binary/pwn/browser
technique: firefox-arrayobject-in-array-jemalloc-tenuring-spray
tags:
- pwn
- browser
- firefox
- spidermonkey
- jemalloc
- heap-spray
- arrayobject
- ggc
- heap-grooming
- javascript
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1444
  verified_at: '2026-12-21T00:07:33+08:00'
  notes: 已对照原文与配图01/02核对：jsval NaN-boxing 标签、NativeObject/ObjectElements 布局、GGC 16MB nursery 与 moveElementsToTenured 的 nslots<=16 内联门槛、30 槽→256 字节大小类、spray_size 66000 及 shadow jesearch 核验（region size 0256）均与原文一致；无受影响版本声明，未设。重跑 dedup：同文 companion 卡 jemalloc-hole-punch-dom-reclaim-arrayobject-metadata-oob 呈 likely_duplicate 为启发式（tag_overlap 0.6154 + cos 0.9011，trigram 0.196/body_containment 0.215 很低），两卡分别是 5.1 堆喷机制与 5.2 打洞+占洞+改 metadata 得 OOB 的相邻不同原语，非同一条链，均保留。卡内无比赛/会议/作者/团队名。
url: /docs/binary/pwn/browser/binary-pwn-browser-firefox-arrayobject-in-array-jemalloc-tenuring-spray/
draft: false
kb_aliases:
- ArrayObject in ArrayObject 堆喷
- moveElementsToTenured
- ObjectElements 元数据相邻
- Firefox ArrayObject jemalloc 喷射
- 256 大小类 ArrayObject 堆喷
- jemalloc 256 区域
- 0x45464645 堆喷标记
- Firefox 41 ArrayObject spray
---

## 一句话结论

在启用分代 GC（GGC）的 Firefox/SpiderMonkey 里，把大量 `new Array()` 塞进一个 container ArrayObject 并把每个元素填到 30 个槽（240 字节 jsval）；当 container 晋升 tenured 时，`TenuringTracer::moveElementsToTenured()` 因 `nslots = capacity + 2 = 32 > 16` 不满足“内联存放”条件，会把整块 elements 缓冲（16 字节 ObjectElements 头 + 30 个 8 字节 jsval）一次性分配到 jemalloc 堆上，正好落在 256 字节大小类；喷 66000 个即可在这些 run 里铺出连续的“元数据 + 数据”块，内容可用 IEEE-754 双精度位模式部分控制、长度可按 8 字节倍数调整。

## 原理

- **jsval（NaN-boxing）**：SpiderMonkey 用 64 位 `JS::Value` 表示值：double 用满 64 位；其它类型用“32 位负载 + 32 位标签”。标签常量（41.0.1）：`JSVAL_TAG_CLEAR = 0xFFFFFF80`，int32 `0xFFFFFF81`、undefined `0xFFFFFF82`、boolean `0xFFFFFF83`、string `0xFFFFFF85`、null `0xFFFFFF87`、object `0xFFFFFF88`。规则：高位 32 位 > `0xFFFFFF80` 才按标签解释为对应类型，否则整 64 位按 IEEE-754 double 解释。因此数组里写 `0x45464645` 实际存成 `45464645 ffffff81`（int32 jsval）。
- **对象与元素布局**：`NativeObject` 前四个指针是 `shape_`、`type_`、`slots_`、`elements_`；`elements_` 指向元素区，元素区前面 4 个 uint32 是 `ObjectElements` 头（flags、initializedLength、capacity、length，共 16 字节，`VALUES_PER_HEADER = 2` 个 8 字节槽），后面才是 jsval 数组元素。数组的 initlen ≤ capacity，length 是 JS 的 `arr.length`。
- **GGC 搬运（为什么元数据会进 jemalloc）**：nursery 硬编码 16MB（`VirtualAlloc`/`mmap`，bump 分配）；minor GC 时 `js::TenuringTracer::moveElementsToTenured()`（`js/src/gc/Marking.cpp`）计算 `nslots = ObjectElements::VALUES_PER_HEADER + srcHeader->capacity`；若 `src->is<ArrayObject>() && nslots <= GetGCKindSlots(dstKind)`（注释即 ≤16）则对象内联存放、无新分配；否则 `zone->pod_malloc<HeapSlot>(nslots)` 在 jemalloc 堆上新分配，把头和元素 `memcpy` 过去并设置 `elements_`。所以容量足够大的数组，其 **metadata 与数据在 jemalloc 里连续**，且可被 JS 索引。
- **大小类精确命中**：`new Array()` 填 30 个元素（j = 0..29）后 capacity = initlen = length = 0x1e；`2 + 0x1e = 32` 个 8 字节槽 = 256 字节，正好占满 jemalloc 256 大小类的一个 region（jemalloc 2 的 bin：2,4,8,16,32,48,…,512,1024,2048）。
- **为什么喷 66000**：nursery 为 16MB，`16777216 / 256 = 65536`；原文取 `spray_size = 66000`，足以填满 nursery 触发 minor GC，让 container 和在世元素晋升、elements 缓冲落到 jemalloc。
- **容量门槛限制**：是否移入 jemalloc 取决于 capacity；`initlen = 1` 的数组（如 `a[0] = "A"`）capacity 为 6，`nslots = 8 ≤ 16`，不会被移出对象本体，所以很小的 size class 用不了。
- **对照旧办法**：typed array 的元数据与用户内容在 GGC/jemalloc 下也不再连续，不能再用“内容紧挨元数据”的旧技巧；而 ArrayObject 的元素区是“头 +（JS 可控的）jsval 数据”连体，这是选它当基本元素的原因。
- **原文核验**：用 shadow（unmask_jemalloc 的模块化重写，支持 WinDBG/GDB/LLDB 的调试脚本）的 `jesearch -s 256 -c 45464645` 在 256 类 run 里搜到连续 region，`jeinfo` 显示 region 大小 0256，内存为 `00000000 0000001e 0000001e 0000001e` 紧跟 `45464645 ffffff81 47484847 ffffff81` 交替。

## 触发条件

- Firefox 32.0 及以上（GGC 默认启用；原文版本 41.0.1，Windows x86 32 位构建）。
- 页面可执行 JS，能分配大量数组并触发 GC（可配合 canvas `TOO_MUCH_MALLOC` 等按需 GC 手段）。
- 目标 jemalloc 大小类由 capacity 决定：填 30 个元素 → 256 字节；其它大小类需选对应 capacity（并满足 nslots > 16）。

## 利用步骤

1. `var container = new Array();`。
2. 循环 `spray_size = 66000` 次：`container[i] = new Array();`，内层 `j = 0; j < 30; j += 2` 写 `container[i][j] = 0x45464645; container[i][j+1] = 0x47484847;`，把 capacity 撑到 0x1e。
3. 分配量顶满 nursery 触发 minor GC，container 及元素晋升，elements 缓冲（头 + 30 槽）进入 jemalloc 256 大小类的 run。
4. 用 shadow 的 `jesearch -s 256 -c 45464645` / `jeinfo` / `jerun` 确认 run 内 region 连续且“头 + 数据”相邻。
5. 后续用隔块释放 + GC 打洞并让受害者对象占洞，借溢出改写相邻 ArrayObject 的 ObjectElements 头（见关联卡）。

## PoC

```js
var spray_size = 66000;                // 16777216 / 256 == 65536，取 66000
var container = new Array();

for (var i = 0; i < spray_size; i++) {
    container[i] = new Array();
    for (var j = 0; j < 30; j += 2) {  // 30 * 8 == 240 字节
        container[i][j]     = 0x45464645;
        container[i][j + 1] = 0x47484847;
    }
}
```

256 大小类 region 内的样子（每个 0x100 字节）：

```
00000000 0000001e 0000001e 0000001e       ; flags, initlen, capacity, length
45464645 ffffff81 47484847 ffffff81 ...  ; 30 个 jsval 槽，共 240 字节
```

shadow 核验：`!py pykd_driver jesearch -s 256 -c 45464645` → 多个 `region 0x141ad100 (region size 0256)`；`jeinfo 141ad200` → `belongs to region 0x141ad200 (size class 0256)`。

## 变体与关联

- [[binary-pwn-browser-firefox-jemalloc-heap-spray-unescape-array-random-padding-gc]]：同为“Firefox jemalloc 堆喷”的另一种形态——用 `unescape` 字符串 + 数组按目标大小类喷块、随机 padding 绕堆喷缓解、目标 run 512，针对 2012 年前后的 Firefox；本卡是 GGC 时代用 ArrayObject tenuring 把“ObjectElements 头 + 数据”整体搬进 jemalloc 256 类。
- [[binary-pwn-browser-firefox-mozjemalloc-formdata-heap-grooming]]：较新 Firefox 用 FormData 做任意大小类分配/释放的堆布局案例。
- 后续步骤：[[binary-pwn-browser-firefox-jemalloc-hole-punch-dom-reclaim-arrayobject-metadata-oob]]（打洞 + 占洞 + 改 metadata 得 OOB）、[[binary-pwn-browser-firefox-oob-arrayobject-dom-vftable-self-pointer-leak]]、[[binary-pwn-browser-firefox-oob-arrayobject-dom-vftable-overwrite-eip-control]]、[[binary-pwn-browser-firefox-fake-jsstring-uint32array-content-arbitrary-read]]。
- 变体：改 capacity 对齐到 1024/2048 等其它大小类；用 Float64Array 之类写内容时注意 typed array 元数据与内容不再连续，故以 ArrayObject 为基本元素。

## 检测与防御

- 版本相关：GGC 与 jemalloc/SpiderMonkey 布局在后续版本有变化（如 59.0 的 jsval 标签位已不同于 41.0.1），本卡数值以 41.0.1 为准。
- 检测：页面短时间分配海量同型小数组、伴随 canvas 尺寸突变或高频 GC；崩溃/内存取证中 jemalloc 256 类 run 内出现大量 `0x45464645` 填充的 ArrayObject。
- 防御：保持浏览器更新（现代化堆硬化、指针/堆隔离）；站点隔离限制单个进程内可被利用的漏洞面。这些措施只能提高利用成本，不能替代修复内存破坏漏洞本身。
