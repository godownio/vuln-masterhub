---
id: binary-pwn-browser-firefox-arraybuffer-length-corrupt-arb-rw-object-leak-virtualprotect
title: Firefox ArrayBuffer 长度破坏链：相邻缓冲区撑到 0x90400 后改数据指针任意读写，Array 泄对象地址定位 xul 基址
type: scenario
domain: binary
path: binary/pwn/browser
technique: firefox-arraybuffer-length-corrupt-arb-rw-object-leak
tags:
- pwn
- browser
- firefox
- spidermonkey
- arraybuffer
- oob
- arbitrary-read
- arbitrary-write
- object-leak
- virtualprotect
- shellcode
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1238
  verified_at: '2026-12-14T09:14:56+08:00'
  notes: 已对照原文与本地图片核对：ArrayBuffer 长度 0x20->0xa0->相邻 0x90400、64 位数据指针右移一位存放、重新初始化视图实现任意读写、特殊值+相邻 Array 泄对象地址、NativeObject.elements 泄 xul 基址、导入表找 VirtualProtect，均与原文一致；原文未给 CVE/版本，未设 affected_versions；dedup 候选为 V8/IE 等不同引擎机制，非重复。原文为思路级完整链，未含最终 shellcode 执行代码；未实际复现。
url: /docs/binary/pwn/browser/binary-pwn-browser-firefox-arraybuffer-length-corrupt-arb-rw-object-leak-virtualprotect/
draft: false
kb_aliases:
- ArrayBuffer 长度破坏任意读写
- 相邻 ArrayBuffer 撑大
- 改 ArrayBuffer 数据指针 AAR AAW
- 任意对象泄露 Array elements
- xul 基址泄露 VirtualProtect
- Firefox 浏览器利用链
---

# 一句话结论

在 Firefox/SpiderMonkey 中，若 JIT/类型混淆类漏洞能把某个 `ArrayBuffer` 的 `byteLength` 从 0x20 改写为 0xa0，就可用这块越界视图把相邻 `ArrayBuffer` 的 `byteLength` 放大到 0x90400 得到超长缓冲区；再改写其数据指针（64 位下右移一位存放）并重新初始化视图，即可对任意地址读写；配合紧邻申请的 `Array` 与特殊值可泄露任意对象地址，经 `NativeObject.elements` 泄露 xul 基址，最后改写导入表调用 `VirtualProtect` 关闭 DEP 执行 shellcode。

# 原理

- **ArrayBuffer 内存布局（64 位）**：`Group_`、`Shape*`、`Slot*`、`Element_`、数据区域指针（存放时右移一位，使用时左移还原）、`byteLength`、指向第一个视图的指针、flag 位。连续申请的多个 `ArrayBuffer` 在内存中相邻，因此改坏一个的长度即可波及下一个。
- **两步放大**：漏洞触发时被混淆的对象是 `Uint8Array` 与 `Uint32Array` 视图，`Uint8Array` 每次只能写 1 字节，单次触发最多把长度改到 0xFF；所以先用漏洞把 `buf[1]` 的 `byteLength` 改成 0xa0，再用这个 0xa0 的越界视图把下一个 `ArrayBuffer` 的 `byteLength` 改为 0x90400，得到超长缓冲区。
- **任意地址读写**：把目标地址右移一位写入超长 `ArrayBuffer` 的数据指针字段，然后**重新初始化**视图（`new Uint8Array/DataView/Uint32Array`）——初始化时引擎按该指针设置数据区，视图即指向任意地址。注意奇数地址右移会丢位需补齐；`Uint32Array` 按 DWORD 读取时高位的 `00` 会丢失，拼接结果要补 0。
- **任意对象泄露**：在 `ArrayBuffer` 后紧邻申请一个不太长的 `Array`（太长会被分配到其他位置），令 `myArray[0]=0x12273447` 作特殊值、`myArray[1]=[]`；用超长 `ArrayBuffer` 在内存中搜索该特殊值，其后的一个 Qword 就是 `myArray[1]` 存放的对象指针，把任意对象地址写进 `myArray[1]` 即可泄露对象地址（也获得一个稳定的对象存放位置）。
- **基址与执行**：通过 `NativeObject` 的 `elements` 泄露 xul 模块基址，再遍历其导入表找到 `VirtualProtect`，把存放 shellcode 的内存页改为可执行。

# 触发条件

- Firefox/SpiderMonkey 存在可破坏 `ArrayBuffer` `byteLength` 的 JIT/类型混淆漏洞（原文未给出具体 CVE 与版本，样本为修改过的测试用例）。
- 64 位进程（数据指针右移一位存放的布局前提），页面可执行 JS 并触发漏洞。
- 需要稳定的堆布局：多个 `ArrayBuffer` 连续分配，`Array` 紧邻其后。

# 利用步骤

1. 连续申请 4 个 0x20 大小的 `ArrayBuffer`，并各建 `Uint8Array`/`Uint32Array` 视图。
2. 触发漏洞（示例为循环中 `v11[18] = 0xa0` 的越界写），遍历检查哪个 `buf` 的 `byteLength` 不再是 0x20，定位被改坏的 `buf[1]`。
3. 用 `buf[1]` 的 0xa0 越界视图把下一个 `ArrayBuffer` 的 `byteLength` 改成 0x90400。
4. 把目标地址右移一位写入超长缓冲区的数据指针字段，重新初始化视图，验证读写任意地址。
5. 用特殊值 + 相邻 `Array` 搜索并泄露任意对象地址；通过 `NativeObject.elements` 泄露 xul 基址，解析导入表找 `VirtualProtect`。
6. 将 shellcode 写入可写内存，调用 `VirtualProtect` 置为可执行并跳转。

# PoC

原文样本的漏洞触发与长度检测核心（完整利用需按目标版本调整偏移与对象布局）：

```js
let buf = [];
for (var i = 0; i < 4; i++) { buf[i] = new ArrayBuffer(0x20); }
var y = new Uint32Array(buf[0]);
const v4 = [y, y, y, y, y];
function v7(v31) {
    if (v4.length == 0) { v4[3] = y; }
    const v11 = v4.pop();
    v11[18] = 0xa0;                 // 越界写把相邻 ArrayBuffer 的 byteLength 改为 0xa0
    for (let v15 = 0; v15 < 10000; v15++) {}
}
v4.__proto__ = [new Uint8Array(buf[0]), y, y];
for (let v31 = 0; v31 < 2000; v31++) { v7(v31); }
for (var i = 0; i < 10; i++) {
    if (buf[i].byteLength != 0x20) { /* 命中被改坏的 ArrayBuffer */ break; }
}
```

# 变体与关联

- 该原语（长度破坏 → 放大 → 改数据指针 → 任意读写）在 V8 中对应 fake Array/backing store 改 data pointer 的利用方式，引擎内部结构不同但思路一致。
- 对象泄露也可用其它容器（如把目标对象放进数组/属性槽后扫描特征值）；模块基址泄露可用任意读遍历模块对象/导入表。
- 关闭 DEP 也可用 JIT 页（可写可执行）直接放 shellcode，不一定要 `VirtualProtect`。

# 检测与防御

- 浏览器与 JS 引擎保持最新，及时修复 JIT/类型混淆漏洞；启用 JIT 硬化与站点隔离。
- 启用指针压缩/隔离堆/沙箱（不同引擎机制不同）增加任意读写到代码执行的难度。
- 检测：异常 `ArrayBuffer` 长度、页面内高频内存扫描特征、对模块导入表的异常读取；崩溃转储中关注 `byteLength` 与数据指针被篡改的 `ArrayBuffer`。
