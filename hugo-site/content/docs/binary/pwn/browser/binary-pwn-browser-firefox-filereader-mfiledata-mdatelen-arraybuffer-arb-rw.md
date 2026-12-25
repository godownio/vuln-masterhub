---
id: binary-pwn-browser-firefox-filereader-mfiledata-mdatelen-arraybuffer-arb-rw
title: Firefox FileReader 任意地址 ArrayBuffer：选 extends="img" 的 HTMLImageElement（0x138）与 FileReader（0x140）同 0x140 大小类相邻，覆写 mFileData/mDataLen 后 OnLoadEndArrayBuffer 调 JS::NewArrayBufferWithContents 得任意读写
type: scenario
domain: binary
path: binary/pwn/browser
technique: firefox-filereader-mfiledata-mdatelen-arbitrary-arraybuffer
tags:
- pwn
- browser
- firefox
- filereader
- arraybuffer
- arbitrary-read
- arbitrary-write
- object-overlap
- size-class
- heap-grooming
- cve-2018-18500
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1332
  verified_at: '2026-12-16T20:50:17+08:00'
  notes: 已对照原文全文与图05/06/07核对：sizeof(FileReader)=0x140、sizeof(HTMLImageElement)=0x138 同 0x140 大小类、FileReader 0x400 大小类无对应 HTML 元素、OnLoadEndArrayBuffer 调 JS::NewArrayBufferWithContents(cx,mDataLen,mFileData)、自定义 img 元素后紧跟 FileReader 布局均与原文一致；原文未给 mFileData/mDataLen 对象内偏移，卡内已标注；未实测。
url: /docs/binary/pwn/browser/binary-pwn-browser-firefox-filereader-mfiledata-mdatelen-arraybuffer-arb-rw/
draft: false
kb_aliases:
- FileReader mFileData 覆写
- FileReader mDataLen 覆写
- OnLoadEndArrayBuffer
- JS::NewArrayBufferWithContents
- HTMLImageElement 0x138 同大小类
- FileReader 0x140
- Firefox 任意地址 ArrayBuffer
---

## 一句话结论

Firefox 的 `FileReader::OnLoadEndArrayBuffer()` 会执行 `mResultArrayBuffer = JS::NewArrayBufferWithContents(cx, mDataLen, mFileData)`：只要在 `readAsArrayBuffer()` 的 `onload` 之前覆写 FileReader 的 `mFileData`（数据指针）与 `mDataLen`（长度），引擎就造出一块指向任意地址、具有任意长度的 ArrayBuffer，得到任意读写。CVE-2018-18500 链路里利用 `sizeof(FileReader)=0x140` 与 `sizeof(HTMLImageElement)=0x138` 同属 0x140 大小类：用 `extends="img"` 的自定义元素，让第一阶段的 ArrayBuffer 正好覆盖紧邻其后的 FileReader 对象。

## 原理

- **sink 代码**：`FileReader::OnLoadEnd` 在 `mDataFormat == FILE_AS_ARRAYBUFFER` 时调用 `OnLoadEndArrayBuffer()`，后者执行 `mResultArrayBuffer = JS::NewArrayBufferWithContents(cx, mDataLen, mFileData);`。`mDataLen`、`mFileData` 是 FileReader 成员，正常由 Blob 数据填充；被网页改写后引擎不会再校验，直接把这个指针和长度包成 ArrayBuffer 交给 JS。
- **正常用法**（原文示例）：`var blob = new Blob(["data to read"]); var fr = new FileReader(); fr.onload = function(e){ var ab = e.target.result; /* 即 mFileData/mDataLen 构造的 ArrayBuffer */ }; fr.readAsArrayBuffer(blob);`
- **为什么用 FileReader 做第二阶段**：第一阶段（XHR `mMapPtr` 覆写）写入的是“新建元素对象指针”这一不可控值，只能读该孤立对象；要做到任意地址 + 任意长度，需要让第一阶段的 ArrayBuffer 视图覆盖一个含“指针+长度”字段的 C++ 对象并改写它。`XMLHttpRequestMainThread` 属 0x400 大小类，列表里没有 HTML 元素与之同大小类；`FileReader` 大小为 0x140，`HTMLImageElement` 为 0x138（取整后同一大小类），可以紧邻放置。
- **布局手法**（原文“相同大小类分配是连续的” + 构造函数时机）：
  1. 自定义元素定义基于 `img`（`customElements.define("x-img", class extends HTMLImageElement {...}, {extends: "img"})`），元素对象类型即 HTMLImageElement；
  2. 先分配大量同类 `<img>`：既耗尽 0x140 大小类 bin 的空闲链、又顺带把 `mHandlesUsed` 推到所需偏移（原文特别指出这与 0x250 偏移所需的前置元素数量契合）；
  3. 自定义元素对象分配后浏览器立即调用其构造函数，构造函数里先创建目标 FileReader 对象，使它们排在该自定义 HTMLImageElement 之后的同一 0x140 run 里；
  4. 漏洞把自定义 HTMLImageElement 指针写进 XHR 的 `mMapPtr`（见关联卡）；`xhr.response` 给出的 ArrayBuffer 起点即该 HTMLImageElement，把响应长度设成 0x1000 即可覆盖其后整排 FileReader（原文图示为 1 个自定义 HTMLImageElement + 8 个 FileReader）；
  5. 在该 ArrayBuffer 视图里定位 FileReader 并改写 `mFileData`/`mDataLen`；
  6. 触发该 FileReader 的 `onload`，得到的 ArrayBuffer 指向任意地址、长度为任意值 → 任意读写。
- **文档中止的副作用**：原文指出在已中止的子 iframe 文档里创建的 XHR/FileReader 对象会脱离父级、无法按预期使用，因此需要在自定义元素构造函数执行窗口内把对象创建/使用调度到仍存活的主页面（见同步卡）。

## 触发条件

- Firefox 63/64 x64（对象尺寸、偏移按该版本 xul 符号），页面可执行 JS。
- 已具备第一阶段 XHR `mMapPtr` 破坏原语（CVE-2018-18500 写入 + FormData 堆布局），且自定义元素基类能选为 `img`。
- 能在构造函数执行窗口内把 FileReader 对象排在自定义 HTMLImageElement 之后，且第一阶段 ArrayBuffer 长度足以覆盖它们。
- 有可触发 `readAsArrayBuffer` `onload` 的 Blob 数据。

## 利用步骤

1. 定义 `extends="img"` 的自定义元素，构造函数里先创建一批 FileReader（`readAsArrayBuffer(blob)` 注册 `onload`），再执行中止文档 + 同步 XHR 的触发逻辑（触发逻辑见 CVE 卡）。
2. 预分配大量 `<img>`：耗空 0x140 bin 空闲链并把 `mHandlesUsed` 推到目标偏移。
3. 放入 `<img is="x-img">`，进入构造函数按原文先创建 FileReader，随后中止文档释放 `mHandles`。
4. 漏洞写入使 XHR `mMapPtr` = 自定义 HTMLImageElement 地址；读 `xhr.response` 得到 0x1000 长、覆盖 img 之后 FileReader 数组的 ArrayBuffer。
5. 借该视图改写某个 FileReader 的 `mFileData = 目标地址`、`mDataLen = 目标长度`。
6. 触发其 `onload`，`onload` 结果（`e.target.result`）即指向任意地址的 ArrayBuffer，完成任意读写。

## PoC

```js
// 64 位 xul 符号尺寸：sizeof(FileReader)=0x140，sizeof(HTMLImageElement)=0x138（同 0x140 大小类）
var blob = new Blob(["data to read"]);
function mkReader() {
  var r = new FileReader();
  r.onload = function (e) { /* e.target.result = JS::NewArrayBufferWithContents(cx, mDataLen, mFileData) */ };
  r.readAsArrayBuffer(blob);
  return r;
}
// 第一阶段 ArrayBuffer（data 指向自定义 HTMLImageElement，长度 0x1000）：
// HTMLImageElement 之后紧跟的 FileReader 对象里，mFileData/mDataLen 被改为：
//   mFileData = 任意地址;  mDataLen = 任意长度
// 触发该 reader onload 后，e.target.result 即为任意地址 ArrayBuffer
var u8 = new Uint8Array(stage1ArrayBuffer);   // 在其后同 run 的 FileReader 上读写字段
```

（原文未给出 `mFileData`/`mDataLen` 在 FileReader 对象内的偏移；示意代码需按版本调试符号补齐偏移并实测。）

## 变体与关联

- 第一阶段 XHR 版 ArrayBuffer 读原语见 `binary-pwn-browser-firefox-xhr-arraybufferbuilder-mmapptr-corrupt-arraybuffer-leak`；写入源见 `binary-pwn-browser-firefox-cve-2018-18500-custom-element-mhandles-write-after-free`；0x1000→0x400 的 run recycling 布局见 `binary-pwn-browser-firefox-mozjemalloc-formdata-heap-grooming`。
- 元素基类可按目标对象大小类选择（原文符号列表：HTMLBRElement/HTMLSharedElement/HTMLHRElement 0x80、HTMLLabelElement 0x88、HTMLDialogElement/HTMLSlotElement 0x90、HTMLInputElement 0x1e0、HTMLFormElement 0x1a0、HTMLMediaElement 0x6c8 等），换目标对象时沿用“自定义元素后紧跟目标对象”的布局法。
- 文档中止后转主页面执行的同步手法见 `binary-pwn-browser-firefox-iframe-postmessage-sync-xhr-mainpage-ordering`。

## 检测与防御

- 及时修复 CVE-2018-18500（Firefox 65.0 及以上）；启用沙箱/站点隔离限制任意读写的进一步利用。
- 崩溃分析中关注 FileReader 与 HTML 元素对象同大小类混排、`mFileData`/`mDataLen` 异常（指向非 Blob 数据区/异常长度）。
- 页面行为：自定义元素构造函数 + 同步 XHR + 大量 FileReader/XHR 批量创建组合具有利用准备特征。
