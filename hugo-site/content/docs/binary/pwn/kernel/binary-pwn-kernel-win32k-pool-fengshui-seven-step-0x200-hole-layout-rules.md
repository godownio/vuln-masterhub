---
id: binary-pwn-kernel-win32k-pool-fengshui-seven-step-0x200-hole-layout-rules
title: Windows 内核池风水（pool fengshui）：按 0x808→0x5F8→0x200→0x538→0xC0 七步分配/释放制造 0x200 空洞，让漏洞缓冲区落入 0xC0 目标对象旁；含 0x1000 页分配方向、同池类型、pool header 三原则
type: scenario
domain: binary
path: binary/pwn/kernel
technique: win32k-paged-session-pool-fengshui-seven-step-hole-layout
tags:
- pwn
- kernel
- windows
- win32k
- pool-feng-shui
- pool-spray
- heap-grooming
- paged-session-pool
- hole-punching
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1402
  verified_at: '2026-12-20T02:57:19+08:00'
  notes: 已对照原文与图02/05-13/40/41核对：BlackHat EU 2013 七步（0x808→0x5F8 留 0x200→0x200→释放 0x5F8→0x538 留 0xC0→0xC0→释放部分 0x200）与幻灯片步骤编号一致、0x1000 页/PreviousSize 分配方向、同池类型与 0x10 池头三原则、FillPath 前后 __debugbreak、对齐修正 0x810/0x5F0/0x530 与最终 !pool（810 Gh15/200 Ustx/c0 Ustx/530 Gh15）均与原文一致。
url: /docs/binary/pwn/kernel/binary-pwn-kernel-win32k-pool-fengshui-seven-step-0x200-hole-layout-rules/
draft: false
kb_aliases:
- pool fengshui
- 池风水
- Windows pool feng shui
- 0x200 hole 漏洞缓冲区
- 七步布局 0x808 0x5F8 0x538
- BlackHat EU 2013 pool fengshui
- 挖洞 填洞 漏洞缓冲区
- 0x1000 页 0x808 分配方向
---

## 一句话结论

漏洞分配的缓冲区地址不可控时，可用 BlackHat EU 2013 演讲的七步“池风水”布局，在 0x1000 池页内精确预留与漏洞缓冲区同样大小（本例 0x200）的空洞：先喷 0x808、0x5F8（留 0x200 隙）、0x200、再释放 0x5F8、喷 0x538（留 0xC0 隙）、喷 0xC0（希望被破坏的目标数据结构）、最后释放部分 0x200 制造空洞；漏洞一分配 0x200 缓冲区，就落进洞里紧贴 0xC0 目标。三项前提是：页内分配方向（>0x808 往页前挤、<0x808 往页尾挤）、对象必须同属一个池类型（本例 Paged Session Pool）、以及计入 0x10 字节 pool header。

## 原理

- **0x1000 页与 freelist 方向**：内核池按 0x1000 页管理。从空页分配时第一个块（PreviousSize==0）从页首开始（“往前面挤”），后续块（PreviousSize!=0）从页尾向前（“往后面挤”）。原文按申请大小归纳：**申请大小 >0x808 的块往页前部挤，<0x808 的块往页尾部挤**（img/13.png：Free Pool Page → 1st alloc 于 front → 3rd/2nd/4th alloc 于 end）。页内落位决定了不同尺寸对象的相邻关系，是布局设计的依据。
- **必须同池类型**：池分 Nonpaged Pool、Paged Pool、Session Pool 等。想 0x200 与 0xC0 对象相邻，它们必须属于同一池类型——本例为 **Paged Session Pool**（作者第二篇曾因混用池类型浪费一天）。
- **块大小含 pool header**：x64 下每块有 0x10 字节 POOL_HEADER，申请 0x20 实际占 0x30；后文“池块大小”均以 `!pool` 的 size 列为准（含池头）。
- **可控数据的选择**：需要能分配指定 nSize 的对象，两条思路——① 找可分配任意 size 的对象（本例 `CreateBitmap`、窗口类菜单名 `lpszMenuName`，各有尺寸经验公式）；② 找能“整除”目标尺寸的对象组合（如 0x80 = 4×0x20，连喷 4 个 0x20 对象顶一个 0x80）。
- **七步布局**（BlackHat EU 2013 幻灯片，img/05.png–img/12.png）：
  1. 大量分配 **0x808** 块占位（0x02: Alloc 0x808 block）
  2. 分配 **0x5F8** 块，留出 **0x200** 空隙（0x03: Alloc 0x5F8 block and make 0x200 hole）
  3. 分配 **0x200** 对象填掉 0x200 空隙（0x04: Alloc 0x200 block）
  4. 释放 0x5F8 块（0x05: Free 0x5F8 block）
  5. 分配 **0x538** 块——0x5F8 − 0x538 = 0xC0，留出 **0xC0** 空隙（0x06: Alloc 0x538 block and make 0xC0 hole）
  6. 分配 **0xC0** 对象填掉 0xC0 空隙：这就是“Data structure we want corruption to”（希望被漏洞破坏的目标结构，0x07: Alloc 0xC0 block）
  7. 释放部分 0x200 对象制造 0x200 空洞（0x08: Make 0x200 Holes）；随后触发漏洞，vul buffer（0x200）落入其中一个空洞，紧邻 0xC0 目标（0x09: Trigger the vulnerability）
- **为何这样排**：受控布局要求 vul buffer 的地址已知/可预测，并且与目标对象相邻，漏洞的越界/溢出写入才能命中目标字段（例如 GDI 位图对象的 SURFOBJ 等）。大块从页首、小块从页尾的分配方向让上述“大块夹空隙→小块填隙→释放→换尺寸再喷”能精确在任意位置留出指定大小的洞。
- **调试定位**：原文在漏洞触发点（`FillPath(hMemDC)` 调用）前后各插一个 `__debugbreak()`，WinDbg 断下后用 `!pool` 查看分配结果，与预期布局比对找出“风水”出错处（原文最初在原 exp 数据下未得到预期布局，改尺寸对齐后复现成功）。
- **对齐修正**：原文按其测试环境把七步尺寸微调为 **0x810 / 0x5F0 / 0x200 / 0x530 / 0xC0**（0x5F0 − 0x530 = 0xC0 仍成立），即“由于内存对齐，更改了一点点布局”；最终 `!pool` 看到每页 `810(Gh15) / 200(Ustx) / c0(Ustx) / 530(Gh15)` 的块序列。

## 触发条件

- 目标为多会话 Windows（分页会话池可用），攻击者可在用户态大量调用可控大小的池分配/释放接口（GDI 位图、窗口类菜单名等）；
- 漏洞分配的缓冲区大小已知且固定（本例 0x200），且池内存在能分配该尺寸的目标/填充对象；
- 设计与目标系统的页内分配方向、池类型一致（>0x808 与 <0x808 的方向；Paged Session Pool）；
- 有调试器可验证（WinDbg `!pool`；可选 `GdiSharedHandleTable`/`HMValidateHandle` 泄露对象地址）。

## 利用步骤

1. **确认漏洞分配特征**：在触发点插 `__debugbreak()`，WinDbg 对分配指针 `!pool`，确认 vul buffer 大小（0x200）与所在池页。
2. **选分配器并标定尺寸公式**：大尺寸（≥0x370）用 `CreateBitmap(cx,2,1,8,NULL)`；小尺寸（0x20–0xa0）用窗口类菜单名 `lpszMenuName`（见关联卡）。
3. **按七步批量“喷—放—喷”**：循环大量分配 0x808 → 0x5F8 → 0x200 → 释放 0x5F8 → 0x538 → 0xC0 → 释放部分 0x200（原文最终实现把尺寸微调成 0x810/0x5F0/0x530，并用 `FENGSHUICOUNT` 枚举批量）。
4. **触发漏洞分配** 0x200 缓冲区，命中预置空洞。
5. **验证**：`!pool <页地址>` 看到每页形如 `810(Gh15) 200(Ustx) c0(Ustx) 530(Gh15)` 的连续块，其中 0x200 处为 vul buffer（或已释放空洞）且紧邻 0xC0 目标。
6. 若布局未命中，按对齐偏差微调尺寸重试。

## PoC

原文复现布局的调用序列（尺寸按原文按对齐修正为 0x810/0x5F0/0x530；0x200 为空洞/漏洞缓冲区尺寸，0xC0 为目标）：

```c
VOID poolFengShui()
{
    HBITMAP hBitmap[FENGSHUICOUNT] = {};

    fengShuiAllocByBitmap(hBitmap, FENGSHUICOUNT, 0x810);          // 第 1 步
    fengShuiAllocByBitmap(hBitmap, FENGSHUICOUNT, 0x5f0);          // 第 2 步
    fengShuiAllocByLpszMenuName(1, FENGSHUICOUNT + 1, 0x200);      // 第 3 步
    DWORD64 leakAddr = getBitmapAddr(hBitmap[0x100]);              // 泄露地址做校验
    __debugbreak();
    std::cout << "[+] Leak Addr is: " << std::hex << leakAddr << std::endl;

    fengShuiFreeByBitmap(hBitmap, FENGSHUICOUNT);                  // 第 4 步
    fengShuiAllocByBitmap(hBitmap, FENGSHUICOUNT, 0x530);          // 第 5 步
    fengShuiAllocByLpszMenuName(FENGSHUICOUNT + 1, FENGSHUICOUNT, 0xc0);   // 第 6 步
    fengShuiAllocByLpszMenuName(FENGSHUICOUNT * 2 + 1, 0x400, 0x200);      // 0x200 相关批
    fengShuiFreeByLpszMenuName(0x100, 0x400);

    leakAddr = getBitmapAddr(hBitmap[0x200]);
    __debugbreak();
    std::cout << "[+] Leak Addr is: " << std::hex << leakAddr << std::endl;
}
```

WinDbg 验证（节选 `!pool`）：每页块布局为 `810 … Gh15 | 200 … Ustx | c0 … Ustx | 530 … Gh15`，例如

```text
kd> !pool rbx
Pool page fffff90142eacae0 region is Paged session pool
 fffff90142eac000 size:  810 previous size:    0 (Allocated) Gh15
 fffff90142eac810 size:  200 previous size:  810 (Allocated) Ustx
 fffff90142eaca10 size:    c0 previous size:  200 (Allocated) Ustx
*fffff90142eacad0 size:  530 previous size:   c0 (Allocated) *Gh15
```

## 变体与关联

- **变体**：目标在页尾时改用“页尾池布局”（把溢出小块放页尾、跨页覆盖下一页前部位图）：见 [[binary-pwn-kernel-ms16-098-cve-2016-3309-bfill-integer-overflow-pool-fengshui-bitmap-arbitrary-rw]]；不同漏洞/版本按 sizeof 对象与对齐重算七步尺寸；0x808 边界与 0x1000 页规则在 Win7/Win8.1 x64 实测，其它版本需重新标定。
- **关联**：[[binary-pwn-kernel-createbitmap-paged-session-pool-size-width-formula-deleteobject]]（大尺寸分配器 CreateBitmap 公式）、[[binary-pwn-kernel-lpszmenuname-registerclass-pool-size-formula-tagwnd-tagcls-offset]]（小尺寸分配器 lpszMenuName 公式）、[[binary-pwn-kernel-nonpaged-pool-spray-ntallocatereserveobject-holes]]、[[binary-pwn-kernel-windows-wnf-paged-pool-spray-hole-digging]]（其它池喷射/挖洞对象）。

## 检测与防御

- 内核/EDR 侧监控：单进程短时间大量 `CreateBitmap`、`RegisterClassEx`/`CreateWindowEx` 并在其后触发 win32k 异常的“喷—放—喷”模式；关注 GDI/USER 句柄数量配额（`GDIProcessHandleQuota`/`UserProcessHandleQuota`）被逼近的进程。
- 修复漏洞本身（分配大小校验、越界写不可控、不给出可控相邻布局的前提）；开启 HVCI/SMEP/SMAP 等缓解提高后续利用门槛。
- 复现/研究时可用 `!poolused`/`dt nt!_POOL_HEADER` 观察分布；不同版本页内分配方向和 pool 类型边界可能变化，需实测。
