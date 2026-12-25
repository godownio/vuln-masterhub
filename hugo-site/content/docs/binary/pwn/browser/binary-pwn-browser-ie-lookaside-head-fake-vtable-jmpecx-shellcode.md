---
id: binary-pwn-browser-ie-lookaside-head-fake-vtable-jmpecx-shellcode
title: IE lookaside 头当伪造对象指针 + 假虚表：释放 1008 字节块令 lookaside 头（如 0x151e58）指向它，虚调用 call [ecx+8] 落到 jmp ecx，回到块首以 00 00 00 00（add [eax],al）起步、jmp +124 掠过指针数组后执行 shellcode
type: scenario
domain: binary
path: binary/pwn/browser
technique: ie-lookaside-head-fake-vtable-jmpecx-shellcode
tags:
- browser
- ie
- jscript
- lookaside
- vtable
- heap-grooming
- shellcode
- jmpecx
- windows
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1474
  verified_at: '2026-12-21T14:57:39+08:00'
  notes: 已对照原文与图07/08/09核对：堆基址 0x150000 时 1008 字节块 lookaside 头在 0x151e58；释放该尺寸块后头槽指向块地址且块前 4 字节被 NULL 覆盖为 00 00 00 00；假虚表布局（string length 4B/jmp +124 4B/124B jmp ecx 指针数组/sub [eax],al*2/shellcode/NUL）与图08一致；虚调用 call [ecx+8]（图09）经 jmp ecx 回块首，两条 add [eax],al 后由 jmp +124 跳到偏移 132 的 sub [eax],al*2 抵消再执行 shellcode，与原文一致；dedup 仅自匹配，相关候选非同链。未验证点：未复现。
url: /docs/binary/pwn/browser/binary-pwn-browser-ie-lookaside-head-fake-vtable-jmpecx-shellcode/
draft: false
kb_aliases:
- lookaside 伪造对象
- lookaside 头 0x151e58
- 伪造虚表 jmp ecx
- jmp +124 跳过虚表
- add [eax],al 起步
- sub [eax],al 抵消
- 1008 字节假虚表
- heapLib vtable
---

## 一句话结论

IE 前端堆分配器用 lookaside 链表按尺寸类缓存刚释放的小块，链表头地址可由堆基址算出（堆基址 0x150000 时 1008 字节块的 lookaside 头在 0x151e58）。把目标对象指针覆写为该 lookaside 头地址，并事先把一个构造好的 1008 字节「假虚表」块释放进 lookaside：虚调用 `mov ecx,[eax]; call [ecx+8]` 取到 `[0x151e58]` 即假虚表块地址，`call [ecx+8]` 命中 `jmp ecx` gadget 跳回块首；块首 4 字节已被 lookaside 的 NULL next 指针覆盖成 `00 00 00 00`（两条 `add [eax],al`），随后 `jmp +124` 跃过 124 字节的 gadget 指针数组，落到两条 `sub [eax],al` 抵消前面的内存改动，再顺序执行 shellcode。

## 原理

- **lookaside 缓存**：小块释放会进入按尺寸类划分的 lookaside 链表（原文：通常不超过 4 个，XP SP2 上见到更多）；分配时优先从 lookaside 取，空了才走普通空闲链。要利用它，先分配足量同尺寸块把 lookaside 取空。
- **头地址可预测**：lookaside 头是堆里按尺寸类排布的静态指针槽；堆基址 0x150000 时，1008 字节（0x3f0）尺寸类的链表头位于 0x151e58。lookaside 空时该槽为 NULL。
- **释放进 lookaside 产生两个效果**：头槽 `[0x151e58]` 变成该释放块的地址（假对象指针的来源）；同时该块前 4 字节被写入 NULL（链表 next 结束标记）——这 4 个 0 字节正好成为 `00 00 00 00` = 两条 `add [eax],al`。
- **虚调用链**：`eax` = 被覆盖的对象指针（0x151e58）→ `mov ecx,[eax]` 得 `ecx = [0x151e58] = 假虚表块地址` → `call [ecx+8]`，而块内偏移 +8 起是一串 124 字节的「jmp ecx gadget 地址」指针数组，取哪个槽这次调用都会转到 `jmp ecx`（原文 IEXPLORE.EXE 的 0x4058b5）。
- **`jmp ecx` 回到块首后的执行**：`ecx` 此时 = 假虚表块地址，跳到块首后按字节执行：`00 00` `00 00`（两条 `add [eax],al`，对 `[eax]` 即 `[0x151e58]` 做加法，后文抵消）→ 偏移 +4 的 `jmp +124`（跳过 4+4+124 字节落点）→ 偏移 +132 的两条 `sub [eax],al` 抵消前面的 add → 随后是 shellcode → 2 字节 NUL 结尾。
- **假虚表块布局（vtable 函数生成，默认 1008 字节）**：`[4B 原字符串长度，进 lookaside 后被 NULL 覆盖][4B jmp +124][124B jmp ecx gadget 地址数组][4B 两条 sub [eax],al][shellcode][2B NUL 结束符]`。所以 +8 到 +0x80 的任何虚表槽被调用都会命中 gadget。
- **对象指针来源**：需要一个能覆盖任意对象指针/函数对象指针的原语（如 CVE-2006-4777 越界读到的指针），或把某对象指针直接改成 lookaside 头地址。

## 触发条件

- IE + JScript；Windows 2000/XP/2003 时代堆（不同版本 lookaside 头偏移不同，需按目标版本重新测算 heapBase/尺寸类偏移）。
- 能把某个将被调用的对象指针覆盖为 lookaside 头地址（或让漏洞把该地址当成对象指针）。
- 已清空对应尺寸类的 lookaside，且把尺寸匹配（1008 字节，16 字节倍数且不是 32/64/256/32768）的假虚表块释放进 lookaside。
- 地址不含 ASLR 或已有地址信息；原文环境未启用阻止堆上数据被当指针/gadget 的机制（无 CFG 等）。

## 利用步骤

1. 构造假虚表块：`vtable = heap.vtable(shellcode, jmpecx)`（如 jmpecx=0x4058b5，默认大小 1008 字节）。
2. 取 lookaside 头地址：`fakeObjectPtr = heap.lookasideAddr(vtable)`（0x150000 基址下为 0x151e58）。
3. 清空该尺寸类的 lookaside：循环 `heap.alloc(vtable)` 100 次（占住并从 lookaside 取走旧块）。
4. 把假虚表块释放进 lookaside：`heap.lookaside(vtable)`（块头 4 字节被 NULL 覆盖，头槽指向该块）。
5. 用原语把目标对象指针改为 `fakeObjectPtr`，让其虚方法被调用（或让漏洞按干净对象指针读取并 call 虚函数）。
6. 控制流：`call [ecx+8]` → `jmp ecx` → 块首 `add [eax],al`×2 → `jmp +124` → `sub [eax],al`×2 还原 → shellcode。

## PoC

```javascript
var heap = new heapLib.ie();
var shellcode = unescape("%uCCCC");      // 测试用 int3；实际换正式 shellcode
var jmpecx = 0x4058b5;                   // IEXPLORE.EXE 中 jmp ecx 的地址（XP 环境）
// 构造含假虚表的 1008 字节块
var vtable = heap.vtable(shellcode, jmpecx);
// 该尺寸的 lookaside 头地址（堆基址 0x150000 时为 0x151e58）
var fakeObjectPtr = heap.lookasideAddr(vtable);

// 清空 lookaside
for (var i = 0; i < 100; i++)
    heap.alloc(vtable);
// 把假虚表释放进 lookaside
heap.lookaside(vtable);
// 之后：将对象指针覆写为 fakeObjectPtr 并触发虚调用
```

块内数据布局（1008 字节）：

```
+0x00  4B   string length        // 进 lookaside 后被 NULL 覆盖 -> 00 00 00 00 (add [eax],al ×2)
+0x04  4B   jmp +124             // 跳过 124 字节指针数组
+0x08  124B addr of jmp ecx      // 每个 dword 都是 jmp ecx gadget 地址
+0x84  4B   sub [eax],al ×2      // 抵消前面两条 add [eax],al
+0x88  xB   shellcode
...    2B   null terminator
```

## 变体与关联

- 同文章：[[binary-pwn-browser-ie-jscript-bstr-substr-arb-block-alloc-collectgarbage-free]]、[[binary-pwn-browser-ie-oleaut32-appdata-bins-plunger-flushcache]]、[[binary-pwn-browser-ie-heap-defragment-freelist-noncoalesced-holes]]、[[binary-pwn-browser-ie-cve-2006-4777-directanimation-keyframe-int-overflow-fakeobj-vtable-shellcode]]（本手法的完整利用）。
- 关联已有卡：[[binary-pwn-browser-ie-com-object-command-string-fake-vtable-winexec-dispatch]]（另一路伪造 vtable 的虚调用劫持）、[[binary-pwn-browser-ie-cve-2013-2551-vml-dashstyle-length-overflow-oob-rw-vftable-hijack]]（虚表劫持）。
- 变体：换 `jmpecx` gadget 所在模块/地址；换其它尺寸类的 lookaside 头（不同 size class 偏移不同）；任意 +8..+0x80 槽皆可；对象指针也可来自其它越界/覆写原语。
- 边界：lookaside 头偏移/堆基址/`jmp ecx` 地址与系统版本、补丁相关；lookaside 必须先清空且尺寸类匹配；假虚表块必须在 lookaside 中（释放后才产生 NULL 头与头指针）；DEP/ASLR/CFG 存在时需另行绕过。

## 检测与防御

- 检测：页面短时间循环分配同尺寸（1008 字节）字符串上百次后释放并反复 `CollectGarbage`；堆块中出现重复的模块内地址（jmp ecx gadget）；IE 进程 EIP 异常落在模块中的 `jmp ecx` 附近；进程中存在 `heapLib` 等库的字符串特征。
- 防御：升级浏览器与堆管理器（lookaside 随机化/堆隔离）；开启 DEP/ASLR/CFG 与 EMET 类缓解；禁用 ActiveX 与不必要的旧版脚本引擎；对可疑页面行为（大量同尺寸分配、块内重复指针）做检测。
