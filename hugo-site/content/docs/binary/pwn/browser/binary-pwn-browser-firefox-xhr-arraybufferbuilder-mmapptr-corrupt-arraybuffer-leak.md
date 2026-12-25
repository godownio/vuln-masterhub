---
id: binary-pwn-browser-firefox-xhr-arraybufferbuilder-mmapptr-corrupt-arraybuffer-leak
title: Firefox XHR mArrayBufferBuilder.mMapPtr 指针覆盖致 ArrayBuffer 读原语：getArrayBuffer 用 mLength 与 mMapPtr 调 NewMappedArrayBufferWithContents，data URI 控长度泄露 HTML 元素对象与 xul 基址
type: scenario
domain: binary
path: binary/pwn/browser
technique: firefox-xhr-arraybufferbuilder-mmapptr-arraybuffer-leak
tags:
- pwn
- browser
- firefox
- xhr
- arraybuffer
- arbitrary-read
- aslr-bypass
- object-leak
- heap
- cve-2018-18500
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1332
  verified_at: '2026-12-16T20:50:14+08:00'
  notes: 已对照原文全文与图01/02/05/06/07核对：sizeof(XMLHttpRequestMainThread)=0x298、mArrayBufferBuilder +0x250、ArrayBufferBuilder 字段 mDataPtr+0x0/mCapacity+0x8/mLength+0xc/mMapPtr+0x10、getArrayBuffer 调 JS::NewMappedArrayBufferWithContents(mLength,mMapPtr)、data URI 控响应长度均与原文/图一致；原文正文 0x250 与图02 推出的对象 +0x260 落点差异卡内已如实标注；未实测。
url: /docs/binary/pwn/browser/binary-pwn-browser-firefox-xhr-arraybufferbuilder-mmapptr-corrupt-arraybuffer-leak/
draft: false
kb_aliases:
- XHR mMapPtr 覆盖
- ArrayBufferBuilder getArrayBuffer
- XMLHttpRequestMainThread 0x298
- mArrayBufferBuilder +0x250
- data URI 控制 ArrayBuffer 长度
- Firefox XHR 对象内存泄露
- NewMappedArrayBufferWithContents
---

## 一句话结论

`XMLHttpRequestMainThread`（sizeof 0x298，属 0x400 大小类）内嵌 `ArrayBufferBuilder mArrayBufferBuilder`（对象 +0x250）；当内存破坏把其中的 `mMapPtr`（`ArrayBufferBuilder` +0x10）改成一个攻击者可控地址，且该 XHR 以 `responseType="arraybuffer"` 接收响应时，`ArrayBufferBuilder::getArrayBuffer` 会用未损坏的 `mLength` 与这个 `mMapPtr` 调 `JS::NewMappedArrayBufferWithContents`，返回数据区指向该地址、长度等于响应长度的 `ArrayBuffer`。在 CVE-2018-18500 链路中写入值是新建的 HTML 元素对象指针，于是拿到读取/修改该孤立元素对象及其后连续内存的 ArrayBuffer，可泄露指向 xul.dll 的成员指针绕过 ASLR。

## 原理

- **对象布局（64 位 xul 符号）**：`sizeof(XMLHttpRequestMainThread)=0x298`，落入 0x400 大小类；`mArrayBufferBuilder` 位于对象 +0x250；`ArrayBufferBuilder` 字段为 +0x000 `mDataPtr`、+0x008 `mCapacity`、+0x00c `mLength`、+0x010 `mMapPtr`。
- **正常流程与可劫持点**：以 arraybuffer 方式收响应时，访问 `xhr.response` 会调用：
  ```cpp
  JSObject* ArrayBufferBuilder::getArrayBuffer(JSContext* aCx) {
    if (mMapPtr) {
      JSObject* obj = JS::NewMappedArrayBufferWithContents(aCx, mLength, mMapPtr);
      if (!obj) {
        JS::ReleaseMappedArrayBufferContents(mMapPtr, mLength);
      }
      mMapPtr = nullptr;
      return obj;
    }
  }
  ```
  只要在进入该函数前改掉 `mMapPtr`，返回值就是一个数据区指向该地址的 ArrayBuffer，`mLength` 不动、仍等于响应体长度。
- **长度可控**：把 XHR 请求资源设为 `data:` URI（原文例：`xhr.open("GET", "data:text/plain,xxxxxxxxxx", true)`）既没有网络延迟，又让响应长度由页面决定；把响应体设得足够大（原文例 0x1000）即可让 ArrayBuffer 覆盖目标对象及其后同 run 的相邻内容。
- **配合漏洞写入**：先用 mozjemalloc/FormData 布局把 0x400 的 XHR 对象铺到刚释放的 0x1000 `mHandles` 内存上（见关联卡）；CVE-2018-18500 的后写把新 HTML 元素指针写进 `mHandles` 偏移处，命中某个 XHR 的 `mArrayBufferBuilder` 区域。原文按 `mArrayBufferBuilder` 偏移写“偏移 0x250”；按调试符号其内 `mMapPtr` 在 +0x10（即对象 +0x260），实际落点需按版本核对。
- **命中判定**：遍历所有创建的 XHR 读 `response`；哪个 ArrayBuffer 里出现不是响应内容的数据（意外数据）就是被破坏的对象。
- **限制**：写入值是 `CreateHTMLElement()` 返回的新 HTML 元素对象指针（不可控，只能通过选择 `extends` 标签决定元素类型/大小），因此该 ArrayBuffer 的起点是这个孤立元素对象、长度由响应体决定；可读取对象成员（含指向 xul.dll 的指针）完成 ASLR 泄露、也可改写其虚表，但元素对象孤立且随后会被 GC 回收，要完全可控的地址与长度需升级到 FileReader 原语（见关联卡）。

## 触发条件

- Firefox 63/64 x64（布局与偏移按该版本 xul 符号），页面可执行 JS。
- 有一个能把 8 字节指针写入 XHR `mArrayBufferBuilder.mMapPtr` 的内存破坏原语（本链路为 CVE-2018-18500）。
- 目标 XHR 已发出请求、处于等待响应状态，且 `responseType = "arraybuffer"`；被写坏后要在访问 `response` 之前不触发其它把它覆盖/重置的路径。
- 响应长度可控（`data:` URI 或可控大小的响应体）。

## 利用步骤

1. 让若干 XHR 以 `responseType="arraybuffer"` 发出 `GET` 请求（`data:text/plain,...`），停留在等待响应状态。
2. 通过 FormData 堆布局（0x1000 → 0x400 run recycling）让 XHR 对象占据 freed `mHandles` 地址。
3. 触发 CVE-2018-18500 释放后写，把新 HTML 元素对象指针写进 `mArrayBufferBuilder` 的 `mMapPtr` 区域。
4. 遍历读取 `xhr.response`：命中的 XHR 返回数据区=该 HTML 元素地址、长度=响应长度的 ArrayBuffer。
5. 在 ArrayBuffer 中读取对象成员，找 xul.dll 相关指针得到模块基址（ASLR 绕过）；随后用元素类型与大小类匹配的 FileReader 方案继续（见关联卡）。

## PoC

```js
// 发出等待响应的 arraybuffer XHR；响应体长度就是将来 ArrayBuffer 的 mLength
function mkXhr(len) {
  var xhr = new XMLHttpRequest();
  xhr.open("GET", "data:text/plain," + "x".repeat(len), true);
  xhr.responseType = "arraybuffer";
  xhr.send(null);
  return xhr;
}
var xs = [];
for (var i = 0; i < 0x100; i++) xs.push(mkXhr(0x1000));
// ... 在这里用 FormData 六步布局 + 触发 CVE-2018-18500 写入 ...
// 命中后：xs[k].response 为数据区指向被写地址的 ArrayBuffer
for (var i = 0; i < xs.length; i++) {
  var ab = xs[i].response;
  if (ab && new Uint32Array(ab)[0] !== 0x78787878) {
    // 响应内容本应全是 'x'(0x78)，出现其它数据即为被破坏的 XHR：泄露/改写目标对象内存
  }
}
```

（示意代码；命中偏移与循环数量需按版本与堆布局实测。）

## 变体与关联

- 同类 sink 还有 FileReader：`JS::NewArrayBufferWithContents(cx, mDataLen, mFileData)`，且 FileReader 与 HTMLImageElement 同大小类，可把指针与长度都变成完全可控，见 `binary-pwn-browser-firefox-filereader-mfiledata-mdatelen-arraybuffer-arb-rw`。
- 写入源与偏移控制见 `binary-pwn-browser-firefox-cve-2018-18500-custom-element-mhandles-write-after-free`；堆布局见 `binary-pwn-browser-firefox-mozjemalloc-formdata-heap-grooming`。
- 另一类 Firefox ArrayBuffer 利用（改 `byteLength` 放大 OOB，而不是改数据指针）见 `binary-pwn-browser-firefox-arraybuffer-length-corrupt-arb-rw-object-leak-virtualprotect`。

## 检测与防御

- 及时修到 Firefox 65.0 及以上；保持 ASLR 与进程沙箱/站点隔离，单靠泄露仍需后续原语才能 RCE。
- 崩溃/异常分析关注 XHR 对象 `mMapPtr` 指向 HTML 元素对象这类跨类型指针。
- 页面行为上，大批 `data:` URI 的 arraybuffer XHR 与自定义元素构造中的导航/同步 XHR 组合是可疑利用特征。
