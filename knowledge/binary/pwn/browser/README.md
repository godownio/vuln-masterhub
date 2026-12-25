# 浏览器利用

## 这层是什么

JIT、渲染引擎、沙箱与逃逸。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [ChakraCore CVE-2019-0539：JIT 忽略 OP_InitClass 改布局的副作用覆写 DynamicObject auxSlots，经 obj→dv1→dv2 双 DataView 链得绝对任意读写](binary-pwn-browser-chakracore-cve-2019-0539-initclass-auxslots-overwrite-dataview-arb-rw.md) | verified | high | 2026-12-17 |
| [ChakraCore CVE-2019-0567：InitProto 副作用被 JIT 忽略导致类型混淆，Obj→DataView 布局实现任意读写并覆写 memmove GOT 执行 shellcode](binary-pwn-browser-chakracore-cve-2019-0567-initproto-type-confusion-dataview-rw.md) | verified | medium | 2026-12-14 |
| [ChakraCore CVE-2019-0609：解释器局部变量超阈值改私有栈，ThreadContext::IsOnStack 不识别致嵌套函数未 boxing，栈 unmap 后 use-after-unmap](binary-pwn-browser-chakracore-cve-2019-0609-interpreter-private-stack-unboxed-uaf.md) | verified | medium | 2026-12-15 |
| [ChakraCore JIT AdjustObjType 漏重载 auxSlots 指针：8 字节 OOB 写改数组段头，addrof/fakeobj + 假 Uint32Array 任意读写](binary-pwn-browser-chakracore-adjustobjtype-auxslots-oob-segment-addrof-fakeobj-arb-rw.md) | verified | medium | 2026-12-15 |
| [Chrome CVE-2018-17462 AppCache 子系统引用计数 UAF 沙箱逃逸：清空缓存走 RemoveCache/CancelUpdate 链后对已释放 AppCache 再减引用计数，0xA0 槽用 net::CanonicalCookie 占位泄漏堆地址，伪造 AppCacheGroup 引用计数 0→1→0 触发 ~AppCacheGroup 的 delete update_job_ 虚调用转 ROP](binary-pwn-browser-chrome-cve-2018-17462-appcache-refcount-uaf-canonicalcookie-leak-rop.md) | verified | medium | 2026-12-18 |
| [Chrome CVE-2019-5786 FileReader 部分加载结果共享底层 ArrayBuffer：未完成时 ArrayBufferBuilder::ToArrayBuffer 原样返回 buffer_ 不拷贝，onprogress 多次 reader.result 得别名 DOMArrayBuffer，externalize/transfer 释放后 UAF](binary-pwn-browser-chrome-cve-2019-5786-filereader-partial-arraybuffer-alias-uaf.md) | verified | medium | 2026-12-17 |
| [Chrome 内任意读写后的地址泄露链：从 Array 构造器 Code 对象 trampoline 取 ArrayConstructor builtin 地址反推 chrome 基址，__cxa_finalize GOT 泄 libc 基址，environ 取栈地址](binary-pwn-browser-v8-chrome-builtin-trampoline-cxa-finalize-got-libc-environ-leak.md) | verified | medium | 2026-12-19 |
| [Chrome 用 --noexpose_wasm 关闭 wasm 时：任意写翻转 libv8.so 全局 FLAG_expose_wasm 重开 wasm，同标签页走 wasm RWX 执行 shellcode](binary-pwn-browser-v8-expose-wasm-flag-flip-reenable-wasm-rwx.md) | verified | high | 2026-11-20 |
| [Chromium RCE 题解链：patch 删除 TypedArray EnsureAttached 检查致 detach 后 UAF，d8 纯 JS 用 unsorted bin 泄露 libc + tcache 劫持 __free_hook 执行 system](binary-pwn-browser-v8-detached-typedarray-uaf-tcache-free-hook-system.md) | verified | high | 2026-11-21 |
| [CVE-2006-4777 DirectAnimation.PathControl KeyFrame 整数溢出：npoints=0x40000801 令 npoints×16/8/4 回绕成 0x8018/0x4008/0x200c 缓冲区，cleanup 按 npoints 遍历 0x200c 缓冲越界读到假对象指针，经 lookaside 假虚表 jmp ecx 执行 shellcode](binary-pwn-browser-ie-cve-2006-4777-directanimation-keyframe-int-overflow-fakeobj-vtable-shellcode.md) | verified | high | 2026-12-21 |
| [CVE-2014-6332 IE VBScript SafeArrayRedim 边界校验缺失：0x80000000 分配失败造成数组越界读写，伪造 SAFEARRAY 改 COleScript SafeMode 进 GodMode RCE](binary-pwn-browser-ie-cve-2014-6332-safearrayredim-oob-rw-godmode-rce.md) | verified | high | 2026-11-17 |
| [CVE-2018-8373 IE VBScript Default Property Get 回调重入 UAF：ReDim Preserve 释放 array.pvData 后 vbscript!AssignVar 仍用栈上元素地址，0x30 块被二维数组 SAFEARRAY 复用、返回值把 cElements 改写为 0x0FFFFFFF，OOB 类型混淆得任意读写，改 VAR 类型经 NtContinue 执行 shellcode](binary-pwn-browser-ie-cve-2018-8373-default-property-get-redim-uaf-safearray-arb-rw-ntcontinue.md) | verified | high | 2026-12-20 |
| [CVE-2019-0888：Windows ADO Recordset.NextRecordset 的 RecordsAffected 参数 UAF——ProcessRecordsAffected 浅拷贝 VariantClear 释放 VT_DISPATCH，借 2018-8174 类型混淆取任意读写并绕 Win10 LFH 随机化](binary-pwn-browser-ado-nextrecordset-recordsaffected-uaf-cve-2019-0888.md) | verified | medium | 2026-12-15 |
| [CVE-2019-5782 V8 Typer 范围误算删除 CheckBounds：arguments.length 经 ArgumentsLength 重算为 Range(0,0) 致越界写，改相邻数组 length 得 OOB → ArrayBuffer 任意读写 → div 虚表栈劫持 ROP 执行 shellcode](binary-pwn-browser-v8-cve-2019-5782-arguments-length-shift-range-checkbounds-oob-arraybuffer-vtable-rop.md) | verified | high | 2026-12-15 |
| [d8.serializer 暴露的 WasmModule 序列化绕过信任边界：改写序列化流中 TurboFan 已编译代码为 shellcode，反序列化调用即执行](binary-pwn-browser-d8-serializer-wasm-module-code-patch-shellcode.md) | verified | high | 2026-11-14 |
| [Edge MemGC 双堆盲区 UAF（CVE-2018-8179）：setRemoteCandidates 把元素指针复制进 DOM 堆 CModernArray 缓冲区，Chakra 堆 GC 不扫描他堆内存，getter 重入使已复制对象被回收重占](binary-pwn-browser-edge-cve-2018-8179-memgc-dual-recycler-blindspot-uaf.md) | verified | medium | 2026-12-19 |
| [Firefox ArrayBuffer 长度破坏链：相邻缓冲区撑到 0x90400 后改数据指针任意读写，Array 泄对象地址定位 xul 基址](binary-pwn-browser-firefox-arraybuffer-length-corrupt-arb-rw-object-leak-virtualprotect.md) | verified | medium | 2026-12-14 |
| [Firefox CVE-2018-18500：HTML5 解析器在自定义元素构造回调期间中止文档释放 mHandles，返回后写回新元素指针致 Write-After-Free](binary-pwn-browser-firefox-cve-2018-18500-custom-element-mhandles-write-after-free.md) | verified | high | 2026-12-16 |
| [Firefox CVE-2019-11707：IonMonkey 内联 Array.pop 只检查 ArrayPrototype 索引属性，中间原型绕过致类型混淆](binary-pwn-browser-firefox-cve-2019-11707-ionmonkey-arraypop-prototype-type-confusion.md) | verified | medium | 2026-12-15 |
| [Firefox FileReader 任意地址 ArrayBuffer：选 extends="img" 的 HTMLImageElement（0x138）与 FileReader（0x140）同 0x140 大小类相邻，覆写 mFileData/mDataLen 后 OnLoadEndArrayBuffer 调 JS::NewArrayBufferWithContents 得任意读写](binary-pwn-browser-firefox-filereader-mfiledata-mdatelen-arraybuffer-arb-rw.md) | verified | medium | 2026-12-16 |
| [Firefox GGC 下 ArrayObject 套 ArrayObject 堆喷：container 晋升时 moveElementsToTenured 把 ObjectElements 头与 30 个 jsval 槽整块搬入 jemalloc 256 大小类，数组元数据与数据相邻](binary-pwn-browser-firefox-arrayobject-in-array-jemalloc-tenuring-spray.md) | verified | medium | 2026-12-21 |
| [Firefox jemalloc 堆喷 jemalloc_spray：unescape 串 + 数组按目标大小类喷块（1024×320 字节 → 目标 run 512），每块随机 padding 绕堆喷缓解，隔块 delete/置 null + trigger_gc 强制 GC 造空洞后重填；配合 GDB 脚本 unmask_jemalloc 观察 jemalloc 内部](binary-pwn-browser-firefox-jemalloc-heap-spray-unescape-array-random-padding-gc.md) | verified | medium | 2026-12-20 |
| [Firefox jemalloc 风水：ArrayObject 隔块释放打洞后 GC 回收，用 256B 带虚表 DOM 对象（SVGImageElement）占洞，借其上的溢出覆写相邻 ArrayObject 的 ObjectElements 头（length 改 0x666）得越界读写数组](binary-pwn-browser-firefox-jemalloc-hole-punch-dom-reclaim-arrayobject-metadata-oob.md) | verified | medium | 2026-12-21 |
| [Firefox mozjemalloc 堆布局用 FormData 任意分配/释放：nsTArray 缓冲按 RoundUpPow2(8+n×0x30) 取 0x400/0x800/0x1000，delete 同名键整块释放，LIFO 与 run recycling 让释放的 0x1000 mHandles 被 0x400 XHR 复用](binary-pwn-browser-firefox-mozjemalloc-formdata-heap-grooming.md) | verified | high | 2026-12-16 |
| [Firefox XHR mArrayBufferBuilder.mMapPtr 指针覆盖致 ArrayBuffer 读原语：getArrayBuffer 用 mLength 与 mMapPtr 调 NewMappedArrayBufferWithContents，data URI 控长度泄露 HTML 元素对象与 xul 基址](binary-pwn-browser-firefox-xhr-arraybufferbuilder-mmapptr-corrupt-arraybuffer-leak.md) | verified | medium | 2026-12-16 |
| [Firefox 利用的跨文档执行同步：子 iframe 文档中止后主页面续跑，同步 XHR 阻塞期间派发 postMessage 让主页面在子文档脚本中间先执行（point1→point2→point3）](binary-pwn-browser-firefox-iframe-postmessage-sync-xhr-mainpage-ordering.md) | verified | high | 2026-12-16 |
| [Firefox 无特权 JS 按需触发 GC：改 canvas 2D 尺寸逼 CanvasRenderingContext2D::EnsureTarget 走 JS_updateMallocCounter → TOO_MUCH_MALLOC 路径触发 triggerGC](binary-pwn-browser-firefox-canvas-ensuretarget-too-much-malloc-gc-trigger.md) | verified | medium | 2026-12-21 |
| [Flash 漏洞利用的 shellcode 模板：运行时回填 5 个占位符，eax=0x4D 后 call 进 ntdll.ZwPrivilegedServiceAuditAlarm+5 的 syscall stub 中间入口调 NtProtectVirtualMemory，逐 0x1000 块把 payload 设为 RWE 再 call edi](binary-pwn-browser-flash-exploit-shellcode-template-ntdll-midcall-ntprotectvirtualmemory.md) | verified | medium | 2026-12-20 |
| [IE 11 jscript9 TypedArray UAF（MS16-063）利用：postMessage 释放 ArrayBuffer 后越界写，篡改 Uint8Array 元数据拿任意读写，再用 Chakra JIT 缓冲区绕过 CFG](binary-pwn-browser-ms16-063-jscript9-typedarray-uaf-jit-cfg-bypass.md) | verified | medium | 2026-11-20 |
| [IE CVE-2012-1876 mshtml col span 堆溢出：列数组不扩容二次写入改写 BSTR 长度越界读基址，二次溢出覆盖 CButtonLayout 虚表 ROP 执行](binary-pwn-browser-ie-cve-2012-1876-ctablelayout-col-span-heap-overflow-bstr-length-leak-vftable-rop.md) | verified | high | 2026-11-18 |
| [IE CVE-2012-4792：CButton 释放后 CDoc Default Element 槽悬垂指针 UAF，className/title 精确回占 0x58 堆块 + 堆喷射 + hxds.dll ROP 绕过 ASLR/DEP](binary-pwn-browser-ie-cve-2012-4792-cbutton-uaf-default-element-heap-placeholder-rop.md) | verified | high | 2026-11-17 |
| [IE CVE-2013-2551 VML dashstyle 长度整数溢出：越界读写、信息泄露与虚表劫持 RCE](binary-pwn-browser-ie-cve-2013-2551-vml-dashstyle-length-overflow-oob-rw-vftable-hijack.md) | verified | high | 2026-11-18 |
| [IE JScript 用 BSTR 字符串在默认进程堆任意大小分配/释放：substr 生成 len*2+6 字节块，去引用后 CollectGarbage() 经 SysFreeString 回收，MSHTML/JScript/ActiveX 共用同一进程堆](binary-pwn-browser-ie-jscript-bstr-substr-arb-block-alloc-collectgarbage-free.md) | verified | high | 2026-12-21 |
| [IE jscript.dll CVE-2020-0674：Array.sort 比较器参数未入 GC 的 UAF，经 GcBlock/Property 错位泄漏到 NtContinue 虚表劫持 RCE](binary-pwn-browser-ie-cve-2020-0674-jscript-sort-gc-uaf-exploit.md) | verified | high | 2026-12-13 |
| [IE lookaside 头当伪造对象指针 + 假虚表：释放 1008 字节块令 lookaside 头（如 0x151e58）指向它，虚调用 call [ecx+8] 落到 jmp ecx，回到块首以 00 00 00 00（add [eax],al）起步、jmp +124 掠过指针数组后执行 shellcode](binary-pwn-browser-ie-lookaside-head-fake-vtable-jmpecx-shellcode.md) | verified | high | 2026-12-21 |
| [IE VBScript VbsJoin SafeArray 引用计数 UAF（CVE-2019-1208）：回调中新建 SafeArray 未被 AddRef，BSTR 重占伪造 0x7fffffff 数组任意读写，假 Dictionary 调 WinExec](binary-pwn-browser-ie-cve-2019-1208-vbsjoin-safearray-uaf-fake-dictionary-winexec.md) | verified | medium | 2026-12-14 |
| [IE VBScript 只有任意写无泄漏时的任意读构造：超大 VARIANT 数组覆盖固定地址并写入 VT_BYREF|VT_I4 伪造元素，相邻 VT_DISPATCH 元素泄漏对象地址](binary-pwn-browser-ie-write-what-where-to-arbitrary-read-variant-array-vt-byref.md) | verified | high | 2026-12-15 |
| [IE 堆碎片整理 + freeList 空洞：大量 0x2010 分配填满碎片后，三连块只释放中间块避免合并，让下一次同尺寸分配复用含受控数据的块](binary-pwn-browser-ie-heap-defragment-freelist-noncoalesced-holes.md) | verified | high | 2026-12-21 |
| [IE11 CVE-2021-26411 1day 利用：属性节点双击放 UAF + DataView/VBArray 类型混淆做 AAR/AAW，劫持 RPC 调度表调用 WinExec 执行命令](binary-pwn-browser-ie-cve-2021-26411-uaf-rpc-winapi-call.md) | verified | high | 2026-11-16 |
| [IE8 DOM 快速路径 IDispatchEx PUTREF 类型混淆（CVE-2019-0752）：DISPATCH_PROPERTYPUTREF 绕过 PROPERTYPUT 位检查被路由到 _FastInvokeTable getter，CElement::get_scrollLeft 误作 setter 得 write-what-where](binary-pwn-browser-ie-cve-2019-0752-idispatchex-putref-fastinvoke-scrollleft-write-what-where.md) | verified | high | 2026-12-15 |
| [J2V8 老版本 V8（9.3.345.11）TheHole + Map 状态破坏：小窗口 OOB 读 wasm RWX 并改写 ArrayBuffer/DataView 执行 shellcode](binary-pwn-browser-j2v8-thehole-map-corruption-wasm-rwx.md) | verified | medium | 2026-11-06 |
| [JavaScriptCore boxDouble 漏掉 purifyNaN：NaN-boxing 类型混淆 fakeobj → addrof/任意读写 → JIT RWX 执行 shellcode](binary-pwn-browser-jsc-boxdouble-purifynan-fakeobj-jit-rwx.md) | verified | medium | 2026-11-10 |
| [JavaScriptCore 任意读写到代码执行：逐级解引用 JSFunction 对象（+0x18→+0x18→+0x18→+0x28）取未中毒的 JIT RWX 页指针，在 JIT 页 +32 处覆写 shellcode 并调用函数触发](binary-pwn-browser-jsc-jsfunction-unpoisoned-jit-pointer-shellcode-overwrite.md) | verified | medium | 2026-12-21 |
| [JavaScriptCore 相对越界读写升级任意读写：相邻 JSArray 构造 addrof/fakeobj，JSObject 内联字段伪造 Float64Array + StructureID 喷射猜解（instanceof 校验），fakearray[2] 改写 utarget 后备存储指针](binary-pwn-browser-jsc-fake-typedarray-structureid-spray-arb-rw.md) | verified | medium | 2026-12-21 |
| [JS 引擎 nvars uint16 回绕：bytecode slot 越界写伪造 JSClass.convert 执行 shellcode](binary-pwn-browser-nvars-uint16-wrap-bytecode-slot-oob-fake-class-convert.md) | verified | high | 2026-11-06 |
| [ms-help 协议加载未启用 ASLR 的 hxds.dll：借固定地址 gadget 为 IE 漏洞利用提供 ASLR 绕过与 ROP 栈迁移](binary-pwn-browser-ms-help-hxds-non-aslr-dll-rop-aslr-dep-bypass.md) | verified | medium | 2026-11-17 |
| [MS06-055 IE VML 栈溢出（CVE-2006-4868）：vgx.dll SHADETYPE_TEXT::TEXT 未限长复制 <v:fill method> 字符串覆盖返回地址，200×1MB 0x90 堆喷覆盖 0x0C0C0C0C 滑行执行 shellcode](binary-pwn-browser-ie-ms06-055-vml-vgx-shadetype-text-stack-overflow-heapspray-0c0c0c0c.md) | verified | high | 2026-12-15 |
| [OLEAUT32 APP_DATA 的 BSTR 缓存（4 bin×6 条）与 plunger 清缓存：6 块最大尺寸块挤掉小缓存块，让 BSTR 分配/释放真正落到 HeapAlloc/HeapFree](binary-pwn-browser-ie-oleaut32-appdata-bins-plunger-flushcache.md) | verified | high | 2026-12-21 |
| [Skia 三次样条定点细分精度越界：SkCubicEdge 对负 D 的右移截断把 fCDx 从 -189 放大到 -190，64 段迭代后曲线坐标跌破 -0.5，crispEdges SVG 在 x=-1 渲染并借 linearGradient 选用 SkARGB32_Shader_Blitter 单行缓冲写入 width+1 像素致堆越界写](binary-pwn-browser-skia-cubic-edge-fixedpoint-rightshift-precision-offclip-shader-blitter-oob.md) | verified | medium | 2026-12-21 |
| [Skia 路径绘制按对象裁剪通过即关闭逐像素裁剪：裁剪检查 round_down_to_int 与光栅化 SkScalarRoundToFDot6 对 -0.499 结论相反（0 vs -0.5），再叠加 SkFixedMul 负数乘积右移失真把线起点 x 压到 -0.5 以下，整数化后在 x=-1 绘制，SVG 图像即可触发越界写](binary-pwn-browser-skia-path-clip-rounding-sfixedmul-precision-oob-write.md) | verified | high | 2026-12-21 |
| [SwiftShader 纹理放大复制循环用浮点迭代累加（x += w）传播舍入误差：源/目标宽度 5828→8132 时末尾列采样坐标反而偏大约 0.64，int 截断成越界索引，越界读源纹理分配之后整行像素并经 WebGL 泄漏给 JS](binary-pwn-browser-swiftshader-texture-upscale-float-accumulation-oob-read.md) | verified | high | 2026-12-21 |
| [V8 6.3 RedundancyElimination CheckMaps 子集兼容判定致 JIT 类型混淆：trigger 回调换 map 得 addrof/fakeobj，伪造 map+ArrayBuffer 用 DataView 任意读写，改 JSFunction+0x38 code 指针写 shellcode](binary-pwn-browser-v8-redundancy-elimination-checkmaps-subset-type-confusion-jit-shellcode.md) | verified | high | 2026-12-16 |
| [V8 6.7 后 code 不可写时的栈 ROP：把 0x200 个 retn 滑板与 pop rdi/rsi/rdx + mprotect 链铺在 environ 之下，程序返回沿 retn 滑入链并把 Uint8Array 里的 shellcode 页改为 RWX](binary-pwn-browser-v8-retn-sled-stack-rop-mprotect-shellcode.md) | verified | medium | 2026-12-19 |
| [V8 6.x 完整提权链：越界 double 数组改写相邻 FixedArray length 得大范围 OOB，elements 数组泄对象地址，改 ArrayBuffer backing_store 任意读写，覆写 RWX JIT 代码页执行 shellcode](binary-pwn-browser-v8-oob-double-array-arraybuffer-backingstore-jit-rwx-shellcode.md) | verified | high | 2026-12-14 |
| [V8 Array.from 自引用输出数组 + 迭代器中途缩小 length：GenerateSetLength 用 SmiLessThan 判快路径，把迭代次数直接写入 length 导致 backing store 越界读写（crbug 821137）](binary-pwn-browser-v8-array-from-mutated-length-generatesetlength-oob.md) | verified | high | 2026-12-16 |
| [V8 Array.from 越界数组全链：喷射 ArrayBuffer/对象按 Smi 标记定位→改 BackingStore 任意读写→堆 chunk 扫描找 main_arena 泄 libc→environ 取栈→0x100 个 ret 栈喷 + mprotect ROP 执行 shellcode](binary-pwn-browser-v8-array-from-oob-spray-backingstore-heap-scan-libc-environ-stack-spray-rop.md) | verified | high | 2026-12-16 |
| [V8 Crankshaft 属性存储越界写 empty_fixed_array 紧邻的内置 null 字符串：改 length 用 charCodeAt 泄露对象地址，把 ArrayBuffer 长度字段地址写进 hash 槽当伪 HeapNumber 指针覆写 backing_store 得任意读写，再改 JSFunction+0x38 code 入口写 shellcode](binary-pwn-browser-v8-crankshaft-empty-fixed-array-property-store-oob-null-string-shellcode.md) | verified | medium | 2026-12-20 |
| [V8 CVE-2018-17463：Object.create 副作用注解错误致 TurboFan 删除 CheckMaps，Property Overlap → addrof/fakeobj → ArrayBuffer 任意读写 → wasm RWX](binary-pwn-browser-v8-cve-2018-17463-object-create-side-effect-checkmaps-type-confusion.md) | verified | high | 2026-11-13 |
| [V8 CVE-2020-6418：JSCreate 副作用使 Array.pop 跳过 Map 校验，SMI/DOUBLE 类型混淆→OOB→任意读写→Wasm RWX 执行](binary-pwn-browser-v8-cve-2020-6418-jscall-pop-side-effect-type-confusion-wasm-rce.md) | verified | high | 2026-12-14 |
| [V8 CVE-2023-4427：MapUpdater 未重建 enum cache 导致 for-in 枚举长度与 indices 不一致，越界取属性索引得 fakeobj，wasm RWX 执行 shellcode](binary-pwn-browser-v8-cve-2023-4427-enum-cache-mapupdater-oob-fakeobj-wasm.md) | verified | medium | 2026-12-10 |
| [V8 CVE-2024-12695：Object.assign 缺 properties 类型检查 + FinalizationRegistry 缺 CHECK，SimpleNumberDictionary 头越界后借 WeakCell 链表写构造 cage AAR/AAW 与 wasm execve](binary-pwn-browser-v8-cve-2024-12695-object-assign-finalization-registry-dictionary-oob-wasm-rce.md) | verified | high | 2026-11-06 |
| [V8 Issue 2046：NewFixedArray/FixedDoubleArray 未校验 length，splice 造出超 kMaxLength 数组使 TurboFan 范围推断失真，MaybeGrowFastElements 消除 CheckBounds 后 OOB 写升级为 ArrayBuffer/wasm 任意读写 RCE](binary-pwn-browser-v8-issue-2046-newfixedarray-length-overflow-splice-turbofan-oob-wasm-rce.md) | verified | high | 2026-11-21 |
| [V8 LoadElimination 处理 elements kind 转换漏掉 alias KillMaps：CheckMaps 被误删致 double/对象数组类型混淆→OOB 改相邻数组 length→任意读写](binary-pwn-browser-v8-load-elimination-transition-elements-killmaps-type-confusion.md) | verified | high | 2026-11-20 |
| [V8 TurboFan JS→Wasm 延续帧签名漏比较导致类型混淆](binary-pwn-browser-v8-wasm-frame-state-type-confusion.md) | verified | high | 2026-11-04 |
| [V8 TurboFan Math.expm1(-0) 类型推断错误：NumberExpm1/JSCallTyper 类型不含 -0，Object.is 折叠 false 删除 CheckBounds 致 double 数组 OOB](binary-pwn-browser-v8-math-expm1-minuszero-type-checkbounds-oob.md) | verified | medium | 2026-12-14 |
| [V8 TurboFan max safe integer 边界 Range 失配：SpeculativeNumberAdd 类型上界被 double 舍入低估在 2^53，减法归零再乘 3 加 2 放大真实范围后 CheckBounds 被删致 JS 数组越界写](binary-pwn-browser-v8-range-double-precision-max-safe-integer-checkbounds-oob.md) | verified | medium | 2026-12-19 |
| [V8 TurboFan ReduceInt32Add 注入 2+2=>5 错误常量折叠 + simplified-lowering 边界检查恒假：JS 数组短距越界泄露 map/properties](binary-pwn-browser-v8-reduceint32add-2plus2eq5-typer-hardening-oob.md) | verified | high | 2026-11-08 |
| [V8 TurboFan Uint32LessThan 常量折叠被改为 left < right+1（两字节 patch）：CheckBounds 判 index==length 越界为真被删成 off-by-one；idx&0xfff/数组取值/Phi 让范围非单值绕过 LoadElimination 消除，double 数组 OOB → 类型混淆 addrof → ArrayBuffer backing_store 任意读写 → wasm rwx shellcode](binary-pwn-browser-v8-turbofan-uint32lessthan-plus1-checkbounds-off-by-one.md) | verified | medium | 2026-12-15 |
| [V8 TurboFan 字段依赖缺失类型混淆：删除 FieldRepresentation/FieldType dependency + constness 强制 kConst，伪造 ArrayBuffer 任意读写写 WASM RWX](binary-pwn-browser-v8-field-dependency-removal-type-confusion-fake-arraybuffer-wasm.md) | verified | high | 2026-12-14 |
| [V8 TurboFan 逃逸分析 MergeFields 合并新输入不更新 Phi 类型：CheckBounds 按陈旧 Range(0,1) 被删除致 double 数组越界读写](binary-pwn-browser-v8-escape-analysis-mergefields-phi-type-checkbounds-oob.md) | verified | medium | 2026-12-14 |
| [V8 TurboFan 逃逸分析 VirtualObject map 缓存失效遗漏：CheckMaps 被误删致 FixedArray/FixedDoubleArray 类型混淆 → addrof/fakeobj → fake ArrayBuffer 任意读写](binary-pwn-browser-v8-escape-analysis-virtual-object-map-cache-type-confusion.md) | verified | medium | 2026-11-18 |
| [V8 WasmGC 引入 WasmObject 后旧键值存储内联缓存类型混淆：WasmArray 被当 JSObject 扩容，回写 elements 覆写 length 得 OOB 读写](binary-pwn-browser-v8-wasmgc-wasmobject-inline-cache-keyed-store-oob.md) | verified | medium | 2026-12-13 |
| [V8 任意读写且 wasm/free hook 不可用时的栈 ROP 路线：printf GOT 泄 libc→environ 取栈地址→栈上铺 ROP 调 mprotect 执行堆上 shellcode](binary-pwn-browser-v8-arb-rw-libc-environ-stack-rop-mprotect-shellcode.md) | verified | medium | 2026-11-20 |
| [V8 劫持 Wasm LazyCompile：首次调用前篡改 WasmTrustedInstanceData.jump_table_start，使编译完成后跳入错位 shellcode](binary-pwn-browser-v8-wasm-lazycompile-jump-table-start-control-flow-hijack.md) | verified | high | 2026-11-07 |
| [V8 新版 elements map 校验下：只改 JSArray 的 length 与 elements.length 撑大越界，绕开 CHECK 得到稳定 OOB 对象数组与 addrof/fakeobj](binary-pwn-browser-v8-oob-length-overwrite-bypass-elements-map-check-addrof-fakeobj.md) | verified | high | 2026-11-08 |
| [V8 新版 elements map 校验下：新 fake_array 越界改写 JSTypedArray 的 base/external_pointer，控制 data_ptr 实现 AAR/AAW](binary-pwn-browser-v8-fake-array-jstypedarray-dataptr-aar-aaw.md) | verified | high | 2026-11-07 |
| [V8 沙箱内篡改 BytecodeArray 利用 Ignition Ldar/Star 寄存器索引无边界检查实现栈读写与 ROP 沙箱逃逸](binary-pwn-browser-v8-sandbox-bytecode-ldar-star-stack-rop-escape.md) | verified | high | 2026-11-08 |
| [V8 相对 OOB 改堆上 Float64Array 的 backing store 字段（elements 对象 +0x10）为 (addr-0x20)|1：new Float64Array(7) 直接堆内分配，g4[0] 即任意地址读写](binary-pwn-browser-v8-onheap-float64array-backingstore-base-pointer-arb-rw.md) | verified | high | 2026-12-19 |
| [V8 禁用 CodeDependency（DependentCode::InstallDependency 置空）：stable map 的 CheckMaps 节点被省略，数组转 dictionary 后 JIT 仍按旧 map 访问产生 type confusion/OOB；无 wasm 时用 KERNELBASE BasepCurrentTopLevelFilter+8 栈指针 ROP](binary-pwn-browser-v8-code-dependency-disabled-stable-map-checkmaps-omitted-type-confusion.md) | verified | high | 2026-12-15 |
| [V8 自定义 Array.prototype.oob builtin 越界读写：oob() 读/写 elements 末尾紧邻的 JSArray map，互换对象/浮点数组 map 类型混淆得 addrof/fakeobj，伪造 JSArray 任意读写，改 ArrayBuffer backing_store + DataView 写 wasm RWX 页 shellcode](binary-pwn-browser-v8-array-oob-builtin-map-swap-addrof-fakeobj-backingstore-wasm-shellcode.md) | verified | high | 2026-12-15 |
| [V8 自定义 builtin array.coin 的 ToNumber 回调副作用 UAF：elements 句柄过期后写 37 号槽，相邻分配占位得 OOB 数组接 wasm RCE](binary-pwn-browser-v8-arraycoin-tonumber-callback-stale-elements-oob-wasm.md) | verified | high | 2026-12-14 |
| [WebKit JSC CVE-2018-4192：array.reverse() 竞争条件 UAF 强制释放 JSArray butterfly，增长数组 v 重叠重分配后 fill 浮点改写悬垂数组 length 得相对越界读写原语](binary-pwn-browser-webkit-cve-2018-4192-array-reverse-race-uaf-butterfly-relative-rw.md) | verified | high | 2026-12-21 |
| [WebKit JSC CVE-2018-4441：shiftCountWithArrayStorage 洞计数下溢使 hasHoles 失效，unshift 的 memmove 越界改写相邻 butterfly，经 addrof/fakeobj 任意读写写 wasm RWX 执行 shellcode](binary-pwn-browser-webkit-cve-2018-4441-shiftcount-arraystorage-oob-wasm-shellcode.md) | verified | high | 2026-12-13 |
| [WebKit JSC CVE-2020-9802：ArithNegate 的 CSE 忽略 ArithMode 导致数组 OOB，经 StructureID 泄露与任意读写写 JIT 代码区 getshell](binary-pwn-browser-webkit-cve-2020-9802-arithnegate-cse-oob-jit-shellcode.md) | verified | high | 2026-11-18 |
| [WebKit JSC DFG JIT NewTypedArray intrinsic 副作用建模不一致：DFGAbstractInterpreterInlines 对 UntypedUse 调 clobberWorld，DFGClobberize 却只计 read/write(HeapObjectCount)，可致数组类型混淆（指针当浮点读、浮点当指针写）；修复 commit 36dd2d2b 在 DFGClobberize.h 按 child1().useKind() 补 Int32Use/UntypedUse 分支](binary-pwn-browser-webkit-jsc-newtypedarray-clobberize-type-confusion.md) | verified | medium | 2026-12-20 |
| [WebKit JSC RegExp sticky lastIndex 副作用漏检查致 JIT 类型混淆 addrof：lastIndex 对象 toString 把 ArrayWithDouble 变 ArrayWithContiguous，DFG 仍按 double 返回 array[0] 泄露对象地址](binary-pwn-browser-webkit-jsc-regexp-lastindex-side-effect-addrof.md) | verified | medium | 2026-12-15 |
| [无 shellcode/ROP 的 COM dispatch 劫持：伪造 Scripting.Dictionary vtable 把 Exists 槽换成 WinExec，对象内存本身充当 ANSI 命令串（((((\..\ 路径抵消、引用计数预减成字符、pld 重定位 + PowerShell 块注释）](binary-pwn-browser-ie-com-object-command-string-fake-vtable-winexec-dispatch.md) | verified | high | 2026-12-15 |
| [用 Uint32Array 内容承载伪非内联 JSString jsval 绕过 NaN-boxing 写限制：double 槽写不出 >0xFFF00000 的 tag，改在字节可控的 typed array 放伪 jsval（tag 0xffffff85）与伪字符串头（flags 0x49、长度、任意地址指针）实现任意地址读](binary-pwn-browser-firefox-fake-jsstring-uint32array-content-arbitrary-read.md) | verified | medium | 2026-12-21 |
| [被破坏 ArrayObject 越界读相邻 DOM 对象：索引 30 取对象首 8 字节中的 xul 内指针减 41.0.1 基准 0x121deba0 得 xul.dll 基址，索引 35 取 +0x28 自指针泄 jemalloc 堆对象地址](binary-pwn-browser-firefox-oob-arrayobject-dom-vftable-self-pointer-leak.md) | verified | medium | 2026-12-21 |
| [越界 ArrayObject 写相邻 DOM 对象虚表得 EIP 控制：vftable 指针设为 obj_addr - 0x1f4 + 4 并在 +4 写 0x41424344，再对所有喷洒对象调 setAttribute 触发虚调用跳到 0x41424344](binary-pwn-browser-firefox-oob-arrayobject-dom-vftable-overwrite-eip-control.md) | verified | medium | 2026-12-21 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
