---
id: binary-pwn-browser-firefox-canvas-ensuretarget-too-much-malloc-gc-trigger
title: Firefox 无特权 JS 按需触发 GC：改 canvas 2D 尺寸逼 CanvasRenderingContext2D::EnsureTarget 走 JS_updateMallocCounter → TOO_MUCH_MALLOC 路径触发 triggerGC
type: scenario
domain: binary
path: binary/pwn/browser
technique: firefox-unprivileged-js-gc-trigger-canvas-too-much-malloc
tags:
- pwn
- browser
- firefox
- spidermonkey
- gc
- canvas
- javascript
- heap-grooming
- exploit-primitive
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1444
  verified_at: '2026-12-21T00:07:21+08:00'
  notes: 已对照原文与配图03核对：CanvasRenderingContext2D::EnsureTarget → JS_updateMallocCounter → GCRuntime::updateMallocCounter → GCRuntime::onTooMuchMalloc → triggerGC(TOO_MUCH_MALLOC) 调用链（图03）与 PoC（canvas width=36666、循环 10 次、fillRect、height=115）均与原文一致；原文为方法论未声明受影响版本（正文注明 41.0.1 环境），未设 affected_versions；卡内无比赛/会议/作者/团队名。
url: /docs/binary/pwn/browser/binary-pwn-browser-firefox-canvas-ensuretarget-too-much-malloc-gc-trigger/
draft: false
kb_aliases:
- Firefox 无特权 JS 触发 GC
- TOO_MUCH_MALLOC
- CanvasRenderingContext2D::EnsureTarget
- JS_updateMallocCounter
- onTooMuchMalloc
- canvas 2d 触发垃圾回收
- Firefox 按需 GC
- trigger_gc
---

## 一句话结论

Firefox 没有给无特权 JS 的按需 GC API，但把 canvas 2D 上下文反复重建并改大尺寸（如 `width = 36666` 后 `fillRect`），会让 `CanvasRenderingContext2D::EnsureTarget()` 走 `JS_updateMallocCounter()` → `GCRuntime::updateMallocCounter()` → `GCRuntime::onTooMuchMalloc()` → `triggerGC(JS::gcreason::TOO_MUCH_MALLOC)` 这条字面路径，在页面脚本里按需触发一次 GC；这是 Firefox 堆风水（让 nursery 里的对象晋升 jemalloc 或回收空洞）的基础操作。

## 原理

- **为什么需要它**：SpiderMonkey 的分代 GC 把新对象分配在 16MB 的 nursery（bump 分配器）里，minor GC 才把存活对象搬到 tenured heap / jemalloc，并在对象变“老”后按大小类重新分配（见 ArrayObject 堆喷卡）。要控制“何时”发生搬运或回收，就需要一个可重复触发的 GC。
- **没有现成 API**：Firefox 不向非特权 JS 暴露 `gc()`；开发者在 `js/public/GCAPI.h` 里列出了全部 GC 原因（`JS::gcreason`），沿非特权 JS 可达的代码（DOM/Canvas）回溯这些原因的触发路径即可找到入口。
- **原文回溯到的路径**（配图 03 的调用链图）：
  `dom::CanvasRenderingContext2D::EnsureTarget()` → `JS_updateMallocCounter()` → `GCRuntime::updateMallocCounter()` → `GCRuntime::onTooMuchMalloc()` → `triggerGC(JS::gcreason::TOO_MUCH_MALLOC)`。
- **为什么成立**：`getContext("2d")` 及改动 `canvas.width` 会让 2D context 的 target 缓冲区重新分配（宽 36666 × 高 115 的位图约 16MB 级）；`EnsureTarget()` 重建 target 时把分配字节数计入 JS 的 malloc 计数器（`JS_updateMallocCounter`），累计越过阈值后 `onTooMuchMalloc()` 以 `TOO_MUCH_MALLOC` 为理由调用 `triggerGC`。
- **另一条等价思路**：反复创建字符串并 append 到 DOM 节点上也能把分配量顶过阈值；循环次数、字符串大小等参数需按机器调整。

## 触发条件

- Firefox（原文环境：Windows 8.1 x86-64 上运行的 32 位 Firefox 41.0.1）页面可执行 JS。
- 页面能创建 `canvas` 元素并获取 2D 上下文。
- 需要按目标机器的内存/阈值调节 canvas 尺寸与循环次数；原文的 `10` 次、`width = 36666`、`height = 115`、`fillRect(21, 11, 66, 60)` 只是样例参数。

## 利用步骤

1. 用 `document.createElement("canvas")` 建 canvas，设初始 `width = 100`、`height = 115` 并 `appendChild` 到 `document.body`。
2. 循环：每次 `getContext("2d")`，把 `canvas.width` 改成很大的值（`36666`）触发 target 重建与分配，再 `fillRect` 让该 context 真正被使用。
3. malloc 计数越阈值后即由 `TOO_MUCH_MALLOC` 路径触发 GC。
4. 把这段代码放到堆风水的两个阶段之间：ArrayObject 堆喷之后触发 minor GC 促成 tenuring；或隔块 `delete` 之后触发 GC 回收空洞（见关联卡）。

## PoC

```js
var my_canvas = document.createElement("canvas");
my_canvas.id = "my_canvas";
my_canvas.width = "100";
my_canvas.height = "115";

document.body.appendChild(my_canvas);

for (var i = 0; i < 10; i++) {
    var my_context = my_canvas.getContext("2d");
    my_canvas.width = 36666;          // 触发 EnsureTarget → JS_updateMallocCounter
    my_context.fillRect(21, 11, 66, 60);
}
```

尺寸与循环次数为原文样例，不同机器需要调参；另一条可行路径是循环创建字符串并挂到 DOM 节点。

## 变体与关联

- [[binary-pwn-browser-firefox-arrayobject-in-array-jemalloc-tenuring-spray]]：堆喷后需要 GC 才会发生 tenuring / elements 搬入 jemalloc。
- [[binary-pwn-browser-firefox-jemalloc-hole-punch-dom-reclaim-arrayobject-metadata-oob]]：隔块 `delete` 后要靠 GC 把空洞回收到空闲链。
- [[binary-pwn-browser-firefox-jemalloc-heap-spray-unescape-array-random-padding-gc]]：另一篇 Firefox 文章用 `trigger_gc()`（循环 10 万个 `new Array()` 顶爆 nursery）逼 GC 的朴素版本；本卡是“借 malloc 计数器理由”的版本。
- 变体：`new Array()` 大量分配填满 16MB nursery；字符串 + DOM 节点反复创建；更多 `JS::gcreason` 入口可从 `js/public/GCAPI.h` 的枚举出发回溯。

## 检测与防御

- 攻击者能执行页面 JS 时，GC 时机本身不是漏洞；防御依赖阻断后续内存破坏（升级浏览器、启用站点隔离与堆隔离）。
- 检测/研究：页面里出现极大尺寸 canvas 的 2D 上下文反复重建、短时间大量 GC，可作为利用准备期的启发式特征；调试时在 `triggerGC` 下断点可确认 GC 原因为 `TOO_MUCH_MALLOC`。
- 版本相关：该调用链来自 Firefox 41.0.1，现代版本的函数名、阈值与路径可能变化，需按目标版本重新回溯。
