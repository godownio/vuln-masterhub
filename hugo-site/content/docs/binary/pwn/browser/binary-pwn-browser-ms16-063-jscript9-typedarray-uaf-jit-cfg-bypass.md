---
id: binary-pwn-browser-ms16-063-jscript9-typedarray-uaf-jit-cfg-bypass
title: IE 11 jscript9 TypedArray UAF（MS16-063）利用：postMessage 释放 ArrayBuffer 后越界写，篡改 Uint8Array 元数据拿任意读写，再用 Chakra JIT 缓冲区绕过 CFG
type: scenario
domain: binary
path: binary/pwn/browser
technique: ie-jscript9-typedarray-uaf-chakra-jit-cfg-bypass
tags:
- browser
- ie
- jscript9
- typedarray
- uaf
- arbitrary-read-write
- chakra
- jit
- cfg-bypass
- shellcode
- windows
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V974
  verified_at: '2026-11-20T21:12:06+08:00'
  notes: 已对照原文核对：DirectSetItem 未检查 buffer 释放、ArrayBuffer+Int8Array 双引用、postMessage transfer 释放后 setTimeout 延迟写入触发 UAF；Large 堆释放+Uint8Array(0x1456) 堆喷、length(0x1457) 定位、vftable-0x1eeb4 得 jscript9 基址、ArrayBufferAddress 任意读写、Chakra JIT ThreadContext+0x34a074→BackgroundJobProcessor+0x3b0→PageAllocator+0x1c→LargeSegments+0x24→page+0x18、EB 34 与 +0x36 shellcode，均与原文及图片01-06一致（vftable 5b5ceeb4、jscript9 5b5b0000、notepad 弹出）。修正：将版本相关性一句中的来源指代改为『案例在 Win7 上堆喷未成功』。路径 binary/pwn/browser 合法；卡内无来源标注、原文链接、署名或文章 ID 等元数据。未验证点：未复现漏洞利用；偏移与版本绑定，confidence 已为 medium。
url: /docs/binary/pwn/browser/binary-pwn-browser-ms16-063-jscript9-typedarray-uaf-jit-cfg-bypass/
draft: false
kb_aliases:
- MS16-063
- jscript9 TypedArray UAF
- DirectSetItem UAF
- ArrayBuffer detach UAF
- Chakra JIT CFG bypass
- IE 任意地址读写
---

## 一句话结论

IE 11 的 jscript9 在处理 TypedArray 写入时未检查底层 ArrayBuffer 是否已被释放（MS16-063），把 ArrayBuffer `transfer` 给 `postMessage` 后继续用 Int8Array 写入即构成 UAF；先分配并释放一个超过 2MB 的 Large 堆，再用大量 Uint8Array 堆喷占位，借悬空视图改写喷对象的 length 与 ArrayBufferAddress 实现任意地址读写并泄漏 vftable 得到 jscript9 基址；在 Win10 上进一步利用 Chakra JIT 生成的可执行代码缓冲区（写入近跳转 + first-stage VirtualProtect + second-stage shellcode）绕过 CFG，最终执行任意命令。

## 原理

- **UAF 根因**：`Js::TypedArray<char,0>::DirectSetItem` 先按 `this[7]` 检查索引范围，随后直接取 `buffer = this[8]` 并写入 `*(index + buffer)`，全程不判断 buffer 指向的 ArrayBuffer 是否已被释放。
- **双引用构造**：`new Int8Array(arrayBuffer)` 让 TypedArray 与 ArrayBuffer 共享同一块后备存储；`postMessage("", "*", [ab])` 把 ArrayBuffer 作为 transferable 移交并 detach，原后备存储被释放，但 Int8Array 仍持有悬空指针，随后 `ia[100] = 0x41414141` 即 UAF 写。
- **时序**：堆块回收不是即时的，同一轮同步代码里 postMessage 后立即赋值可能不触发；用 `setTimeout(main, 50, ia)` 延后写入即可稳定触发。
- **任意读写**：先分配超过 2MB 的 Large ArrayBuffer 并为其建立 Int8Array 视图，再让该 Large 缓冲区被释放；此时悬空视图覆盖的内存会被随后堆喷的 Uint8Array 对象占用。扫描悬空视图找到喷对象的 length 字段（`0x1456` 位于对象 +0x1c），将其 +1 改为 `0x1457` 可扩展该喷对象的可见范围并定位到该 Uint8Array 对象本体。该对象布局为 `+0x00 vftable`、`+0x10 JavascriptArrayBuffer`、`+0x1c ArrayBufferSize`、`+0x20 ArrayBufferAddress`；通过悬空视图改写 `ArrayBufferAddress`，即可让这个 Uint8Array 指向任意地址，完成任意读/写。
- **基址泄漏**：从 length 字段偏移 -0x1c 读出 vftable 指针，减去该版本固定偏移（案例 0x1eeb4）得到 jscript9.dll 基址，绕过 ASLR。
- **CFG 绕过（Win10）**：伪造 vtable 并覆盖 Uint8Array 的 vftable 时，CFG 会校验间接调用目标是否为合法函数入口，伪造指针会被拦截。Chakra/JIT 生成的代码页是 CFG 认可的合法调用目标，且内容可由攻击者通过任意写修改：触发 JIT 编译一个语句很多的函数，经 `ThreadContext`（`globalListLast` 符号偏移）→ `BackgroundJobProcessor` → `PageAllocator` → `LargeSegments` 找到 JIT 代码缓冲区，在起始处写入 `jmp +0x34` 跳过会被重定位改写的区域，在 +0x36 处写入 first-stage shellcode（约 20 字节，仅调用 VirtualProtect 把页面改为可执行/可写）再跳到 second-stage shellcode，最后重新调用被 JIT 的函数即执行。
- **版本相关性**：对象偏移、符号偏移与 jscript9 基址偏移均与 IE/Windows 版本绑定，案例在 Win7 SP1 x86 + IE 11.0.9600.18204 上分析崩溃，在 Win10 1511 x86 + IE 11.0.10586 上完成利用（案例在 Win7 上堆喷未成功）。

## 触发条件

- 目标使用未安装 MS16-063 修复的 IE 11（案例 Win7 SP1 x86 触发崩溃、Win10 1511 x86 完成利用）。
- 受害者被诱导用 IE 打开攻击者页面，且 JScript 执行未被禁用。
- 堆布局可被堆喷稳定占位（Large 堆回收 + Uint8Array 喷）；Win7 环境可能因堆行为差异导致喷占位失败。
- CFG 绕过依赖 Win10/Chakra JIT 可用，且已知的符号与结构偏移与目标版本匹配。

## 利用步骤

1. 触发 UAF：`ab = new ArrayBuffer(1000*1024)`、`ia = new Int8Array(ab)`、`postMessage("", "*", [ab])` detach、`setTimeout(main, 50, ia)`，在 main 中 `ia[100] = 0x41414141`。开启 `gflags +hpa +ust` 可看到崩溃于 `DirectSetItem` 且释放回溯指向 postMessage。
2. 构造 Large 堆与悬空视图：分配 `0x400*0x400*2 + 0x400*100` 字节 ArrayBuffer 并建立 Int8Array 视图，随后释放（transfer）该缓冲区。
3. 堆喷占位：创建约 0x20000 个 `new Uint8Array(new ArrayBuffer(0x1456))` 对象填充回收的 Large 堆区域。
4. 在悬空视图中按小端 `56 14 00 00` 搜索 length 字段（命中位置即对象 +0x1c），将其加 1 变为 0x1457。
5. 定位对应喷对象本体，读取 `+0x00` 的 vftable 与 `+0x20` 的 ArrayBufferAddress；用 `vtable - 0x1eeb4` 计算 jscript9 基址。
6. 用悬空视图改写该对象的 `ArrayBufferAddress`（length 偏移 +4 起 4 字节），使其指向目标地址，再通过该 Uint8Array 读写任意内存。
7. Win7 路径：在可写内存构造假 vtable（函数指针指向 shellcode），调用 VirtualProtect 后把 Uint8Array 的 vftable 改成假表。
8. Win10 路径：触发 JIT（构造约 6500 条语句的函数并调用约 1000 次），用任意读沿 `ThreadContext → BackgroundJobProcessor → PageAllocator → LargeSegments` 找到 JIT 缓冲区（页面地址 +0x18），写入 `EB 34` 近跳转与 +0x36 处 shellcode，避免覆盖重定位区域；反复 race 与重调 JIT 函数直至执行。
9. 用弹记事本或 Metasploit 生成的 second-stage shellcode 验证代码执行。

## PoC

最小 UAF 触发（案例 POC 形态）：

```html
<script>
function pwn() {
  var ab = new ArrayBuffer(1000 * 1024);
  var ia = new Int8Array(ab);
  postMessage("", "*", [ab]);      // detach：释放后备存储
  setTimeout(main, 50, ia);       // 延迟等待堆回收
  function main(ia) { ia[100] = 0x41414141; }  // 悬空写
}
pwn();
</script>
```

任意读写骨架（示意，偏移随版本）：

```js
// 悬空视图 heapbak 中搜索喷对象 length 0x1456，命中于对象 +0x1c
heapbak[lengthIndex] += 1;                 // 0x1456 -> 0x1457
function setBufferAddress(addr) {          // 改写 ArrayBufferAddress (+0x20)
  heapbak[lengthIndex + 4] = addr & 0xff;
  heapbak[lengthIndex + 5] = (addr >> 8) & 0xff;
  heapbak[lengthIndex + 6] = (addr >> 16) & 0xff;
  heapbak[lengthIndex + 7] = (addr >> 24) & 0xff;
}
var vtable = /* heapbak[lengthIndex - 0x1c] 起 4 字节 */;
var jscriptaddr = vtable - 0x1eeb4;
```

完整 exploit 中 Win10 的 JIT 缓冲区改写为 `EB 34` + first-stage（VirtualProtect）+ second-stage shellcode，案例最终弹出 notepad.exe。

## 变体与关联

- 平台差异：Win7 无 CFG 时可走「假 vtable + VirtualProtect + 覆盖 vftable」；Win10 改用 JIT 代码缓冲区，规避 CFG 对间接调用目标的校验。
- 同类浏览器 ARW 手法：V8 的 fake array / JSTypedArray dataPtr 任意读写、Safari JSC 的 JIT RWX 覆写，与本卡的 TypedArray 元数据篡改思路一致但对象不同。
- 关联：[[binary-pwn-browser-ie-cve-2014-6332-safearrayredim-oob-rw-godmode-rce]]（IE 另一条 OOB→ARW→RCE 链）、[[binary-pwn-browser-ie-cve-2021-26411-uaf-rpc-winapi-call]]（IE UAF）、[[binary-pwn-browser-v8-fake-array-jstypedarray-dataptr-aar-aaw]]（V8 TypedArray ARW）。
- 边界：补丁后 DirectSetItem 会校验 detach；堆喷失败、CFG/ACG/EPM 开启或偏移不匹配时利用失败；JIT 缓冲区改写依赖 JIT 可写且未启用 ACG。

## 检测与防御

- 修复：安装 MS16-063 及后续 IE 累积更新；淘汰 IE，改用受支持浏览器。
- 加固：启用 IE 增强保护模式/AppContainer、ACG（阻止写 JIT 代码页）、CFG 与 EMET 类缓解；禁用不必要的 JScript/ActiveX；限制浏览器进程权限。
- 检测：IE 进程出现异常子进程（notepad/cmd/powershell）或外连；崩溃转储中出现 `DirectSetItem`、`OP_SetElementI` 与 postMessage 释放回溯；浏览器 JIT 代码页被改写的行为（EDR 内存扫描）。
- 防御纵深：邮件/网关拦截 HTML 附件与 exploit 页面；对客户端漏洞利用后的进程链与网络行为做告警。
