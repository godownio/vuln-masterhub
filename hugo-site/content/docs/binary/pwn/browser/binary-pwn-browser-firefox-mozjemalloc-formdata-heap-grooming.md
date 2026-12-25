---
id: binary-pwn-browser-firefox-mozjemalloc-formdata-heap-grooming
title: Firefox mozjemalloc 堆布局用 FormData 任意分配/释放：nsTArray 缓冲按 RoundUpPow2(8+n×0x30) 取 0x400/0x800/0x1000，delete 同名键整块释放，LIFO 与 run recycling 让释放的 0x1000 mHandles 被 0x400 XHR 复用
type: scenario
domain: binary
path: binary/pwn/browser
technique: mozjemalloc-formdata-heap-grooming-run-recycling
tags:
- pwn
- browser
- firefox
- mozjemalloc
- jemalloc
- heap-grooming
- heap-spray
- formdata
- run-recycling
- size-class
- cve-2018-18500
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1332
  verified_at: '2026-12-16T20:50:10+08:00'
  notes: 已对照原文全文与图03/04核对：nsTArray RoundUpPow2(8+n*0x30) 与 11/22/43 对对应 0x400/0x800/0x1000、同名键 delete 清空数组释放 mHdr、六步 0x1000 空洞→mHandles 落洞→释放整 run 回收→0x400 XHR 占回、XHR 0x298 属 0x400 大小类均与原文一致；PoC 为示意，未复跑。
url: /docs/binary/pwn/browser/binary-pwn-browser-firefox-mozjemalloc-formdata-heap-grooming/
draft: false
kb_aliases:
- FormData 堆布局
- mozjemalloc 堆喷
- mFormData.mHdr 释放
- Firefox 堆 grooming
- run recycling 0x1000 到 0x400
- FormData delete 同名键释放缓冲区
- nsTArray 幂次扩容
---

## 一句话结论

Firefox 的 mozjemalloc 按大小类分 bin、同大小类顺序分配地址连续、空闲块 LIFO 复用，并支持把整段空 run 改配给其它大小类（run recycling）；网页端可以用 `FormData` 的 `mFormData`（`nsTArray`）缓冲区大小由 `RoundUpPow2(8 + 对数×0x30)` 决定这一点，在 0x400/0x800/0x1000 三个大小类上做任意分配与整块释放（`delete()` 用同名键一次清空数组）。由此实现“造 0x1000 空洞 → 让解析器 `mHandles` 落进洞 → 释放 `mHandles` 与同 run 其余块 → 创建 0x400 的 XHR 对象占回原 `mHandles` 地址”的堆布局，把对 0x1000 大小类的越界/释放后写转换成对 0x400 对象字段的破坏。

## 原理

- **mozjemalloc 背景**（原文整理）：分配请求按 size class（4,8,16,32,48,…,480,496,512,1024,2048 等）向上取整；chunk 再分为 run，一个 run 服务一个大小类的 region；空闲 region 链表是 LIFO，所以同大小类先 free 再 alloc 很可能拿回同一地址；同一 run 内同大小类的连续分配地址连续（原文例：`x[i]=moz_xmalloc(0x400)` 时相邻元素地址差恰为 0x400）；当一个 run 中分配全被释放，该 run 被回收并按需重新分配给别的大小类（run recycling），因此 0x1000 的 run 可以变成 0x400 大小类的新 run。
- **SpiderMonkey 分配隔离**：自 2017 年 10 月的改动后，`js_malloc()`（JS 引擎对象）与 `moz_xmalloc()`（常规分配）不在同一个堆上。早期“用 ArrayObject 占 `mHandles`、再用大数值覆盖其 length 头造 OOB 数组”的思路因此失效，需要找 C++ 对象作为目标。
- **FormData 的尺寸控制**：`FormData` 内部用 `nsTArray<FormDataTuple> mFormData` 存键值对；`nsTArray_base::EnsureCapacity` 中 `reqSize = sizeof(Header) + aCapacity * aElemSize; bytesToAlloc = RoundUpPow2(reqSize); ActualAlloc::Realloc(mHdr, bytesToAlloc)`。已知 `sizeof(Header)=8`、`sizeof(FormDataTuple)=0x30`，故追加对数与分配大小的关系为：11 对 → 0x400，22 对 → 0x800，43 对 → 0x1000（8+0x30n 向上取 2 的幂）。缓冲区地址保存在 `mFormData.mHdr`。
- **整块释放**：`FormData.delete(name)` 按 key 删除数组里所有同名对；若所有对都用同一个 key，一次 `delete()` 就清空整个数组，`nsTArray` 缩回 0 时释放 `mHdr`，等价于按指定大小类释放一块内存。
- **六步把 0x1000 的 `mHandles` 转给 0x400 的 XHR**（原文图示）：
  1. 创建很多 FormData 并各追加 43 对 → 堆上出现大量连续的 0x1000 块（各自 `mFormData.mHdr`）。
  2. 对其中一些 `delete()` 打出 0x1000 空洞。
  3. 挂子 iframe 让解析器创建 `nsHtml5TreeBuilder`，LIFO 空闲链使 `mHandles` 分配到刚释放的 0x1000 地址（落入空洞）。
  4. 触发漏洞，`mHandles` 连同所在 0x1000 块被释放。
  5. 把剩余 FormData 全部 `delete()` → 该 run 所有块都空出来、被回收并改配给 0x400 大小类。
  6. 创建大量 `XMLHttpRequest`：`XMLHttpRequestMainThread` 大小 0x298，落到 0x400 大小类，于是填满回收后的 run，原 `mHandles` 基址处变成 XHR 对象数组。之后对 `mHandles` 的释放后写（如偏移 0x250）即命中某个 XHR 对象的字段（`mArrayBufferBuilder`）。

## 触发条件

- Firefox / mozjemalloc 环境（原文为 64 位 Firefox 63.0.3 for Windows）。
- 页面可执行 JS，能创建大量 FormData、XMLHttpRequest 与 iframe。
- 需要一个能先把 `mHandles` 释放的写入源（本链路为 CVE-2018-18500）；单靠 FormData 只是堆布局原语。

## 利用步骤

1. 批量创建含 43 对同名键的 FormData，铺出连续的 0x1000 块。
2. 对部分 FormData 调 `delete(同名键)`，在 0x1000 区打出空洞。
3. 创建/挂载子 iframe 触发 HTML 解析器分配 `mHandles`，借 LIFO 让它落到空洞地址。
4. 触发漏洞释放 `mHandles`。
5. 对其余 FormData 全部 `delete(同名键)`，让整个 run 变空并被回收。
6. 批量创建 XHR（目标为 0x400 大小类）；随后由漏洞的释放后写命中落在原 `mHandles` 地址上的 XHR 字段。

## PoC

```js
function fd(n) {                       // n 对同名键决定 nsTArray 缓冲大小
  var f = new FormData();
  for (var i = 0; i < n; i++) f.append("k", "v");
  return f;                            // n=11→0x400, n=22→0x800, n=43→0x1000
}
var spray = [];
for (var i = 0; i < 0x100; i++) spray.push(fd(43));        // 1) 铺 0x1000 块
for (var i = 0; i < 0x100; i += 8) spray[i].delete("k");   // 2) 打 0x1000 空洞
// 3) 挂 iframe 让解析器 mHandles 分配进洞；4) 触发漏洞释放 mHandles
for (var i = 0; i < 0x100; i++) spray[i].delete("k");      // 5) 整 run 变空回收
for (var i = 0; i < 0x1000; i++) new XMLHttpRequest();     // 6) 0x400 XHR 占回
```

（循环次数为示意；尺寸公式与 6 步结构取自原文，具体数量需按目标环境实测。）

## 变体与关联

- FormData 的 `nsTArray` 按 2 的幂扩容，只方便覆盖 0x400/0x800/0x1000；其它大小类需换用别的对象/数组。
- 另一种不做 run recycling 的布局是“同大小类连续分配”：自定义 HTMLImageElement（0x138）与 FileReader（0x140）同属 0x140 类，直接相邻即可被同一 ArrayBuffer 覆盖，见 `binary-pwn-browser-firefox-filereader-mfiledata-mdatelen-arraybuffer-arb-rw`。
- 本条布局服务的写入源见 `binary-pwn-browser-firefox-cve-2018-18500-custom-element-mhandles-write-after-free`，写入落点见 `binary-pwn-browser-firefox-xhr-arraybufferbuilder-mmapptr-corrupt-arraybuffer-leak`。

## 检测与防御

- 及时更新浏览器；启用进程沙箱与站点隔离，提高从堆布局到代码执行的代价。
- 行为特征：页面在短时间内大批量创建 FormData 并集中 `delete()`、紧接着批量创建 XHR/iframe，可作为利用准备的启发式标记。
- 崩溃分析：mozjemalloc 的 run 跨大小类复用本身是正常机制，需结合对象状态（如 XHR 的 `mMapPtr` 指向 HTML 元素对象）判断。
