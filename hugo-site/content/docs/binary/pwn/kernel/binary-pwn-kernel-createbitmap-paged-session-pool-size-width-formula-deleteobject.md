---
id: binary-pwn-kernel-createbitmap-paged-session-pool-size-width-formula-deleteobject
title: CreateBitmap(cx,2,1,8) 的 Paged Session Pool 块大小经验公式（Win8.1 x64）：cx≥0x80 时 (cx−0x80)×2+0x370，否则恒为 0x370；DeleteObject 释放
type: scenario
domain: binary
path: binary/pwn/kernel
technique: createbitmap-paged-session-pool-size-width-formula
tags:
- pwn
- kernel
- windows
- gdi
- bitmap
- pool-feng-shui
- pool-spray
- paged-session-pool
- size-formula
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1402
  verified_at: '2026-12-20T02:57:13+08:00'
  notes: 已对照原文与图13/14/15-29/40/41核对：getGdiSharedHandleTableAddr 的 TEB+0x60、PEB+0xf8 路径与 getBitmapAddr 的 LOWORD*0x18 索引、CreateBitmap(0x10/0x70/0x80→0x370 *Gla5、0x90→0x390 *Gh15、0xA0→0x3B0 *Gh15、0x4A0→0xBB0 且 (4a0-80)*2+370=0xbb0) 实测、公式与 DeleteObject 释放均与原文一致；Gla5/Gh15 的 pooltag 名称以原文截图为据。
url: /docs/binary/pwn/kernel/binary-pwn-kernel-createbitmap-paged-session-pool-size-width-formula-deleteobject/
draft: false
kb_aliases:
- CreateBitmap pool size
- CreateBitmap 尺寸公式
- 0x370 0x390 0x3B0
- Gla5 Gh15 SURFOBJ 池块
- DeleteObject 释放池
- CreateBitmap 任意大小池分配
---

## 一句话结论

在 Windows 8.1 x64 上，`CreateBitmap(cx, 2, 1, 8, NULL)` 会在 Paged Session Pool 分配一个随宽度变化的块：`!pool` 实测块大小（size，含池头）满足经验公式 **`cx >= 0x80 → (cx - 0x80) * 2 + 0x370`，否则恒为 `0x370`**（0x10/0x20/0x70/0x80→0x370，0x90→0x390，0xA0→0x3B0，0x4A0→0xBB0）；`DeleteObject(hBitmap)` 释放。配合 GdiSharedHandleTable 泄露 `hBitmap` 的池块地址，它就是一个可定制 ≥0x370 尺寸的池风水“喷枪”。

## 原理

- **参数**：`CreateBitmap(cx, cy, cPlanes, cBitsPerPel, lpBits)`。原文固定 `cy=2, planes=1, bpp=8, lpBits=NULL`，只改宽度 `cx`：`HBITMAP hBitmap = CreateBitmap(0x10, 2, 1, 8)`。内核会创建 SURFOBJ 等 GDI 对象及其池块，块大小随 cx 线性增长。
- **实测方法**：先 `CreateBitmap`，用 GdiSharedHandleTable 方案（`NtCurrentTeb()` → TEB+0x60 → PEB → PEB+0xf8 → 表；索引 `LOWORD(hBitmap)`；每项 GDICELL64 0x18，首字段 `pKernelAddress`）算出 `hBitmap` 的内核对象/池块地址，插 `__debugbreak()`，WinDbg 里 `!pool <地址>` 读出 `size` 列与 pooltag。
- **实测数据**（原文表格）：
  ```
  0x10 => 0x370
  0x20 => 0x370
  0x70 => 0x370
  0x80 => 0x370
  0x90 => 0x390
  0xA0 => 0x3B0
  0x4A0 => 0xBB0   （验证：(0x4A0 - 0x80) * 2 + 0x370 = 0xBB0）
  ```
- **公式**：
  ```
  if (cx >= 0x80)  size = (cx - 0x80) * 2 + 0x370;
  else             size = 0x370;
  ```
  原文注明该式“可能不太准确，但应付风水布局足够”，且**未计入内存对齐**（以实测为准）。
- **pooltag 观察**：cx ≤ 0x80 的块 `!pool` 显示 `Gla5`（`GdiTAG_HMGR_LOOKASIDE_SURF_TYPE, Binary : win32k.sys`）；0x90 及以上显示 `Gh15`（`GdiTAG_HMGR_SURF_TYPE`）；都在 Paged session pool。
- **释放**：`DeleteObject(hBitmap)`。
- **价值**：池风水需要“能分配任意指定 nSize 的对象”；CreateBitmap 把宽度映射到 0x370 起的任意块大小，覆盖 ≥0x370 的尺寸段（<0x370 的 0x20–0xa0 段则由窗口类菜单名 `lpszMenuName` 补足）。

## 触发条件

- 目标为 Windows 8.1 x64（公式是原文在该环境的实测归纳；其它版本、其它 cy/planes/bpp 组合需重新标定）；
- 可正常调用 `CreateBitmap` / `DeleteObject` 等 GDI API，且进程 GDI 句柄配额足以批量创建；
- 若需观测分配地址/大小：`GdiSharedHandleTable` 可用（原文测试环境；新版本 Windows 已缓解）或能另行泄露 GDI 对象地址。

## 利用步骤

1. 计算尺寸：给定目标池块大小 `size >= 0x370`，取 `cx = (size - 0x370) / 2 + 0x80`；若目标 <0x370 则本对象不适用（改用 lpszMenuName）。
2. 批量 `CreateBitmap(cx, 2, 1, 8, NULL)` 分配（池风水第 N 步喷雾）。
3. 需要释放时 `DeleteObject(hBitmap)`。
4. 调试验证：`getBitmapAddr(hBitmap)` 泄露地址 → `__debugbreak()` → `!pool <addr>` 确认 `size` 与 `Gla5/Gh15` 标签。
5. 若实测 size 与公式差一个对齐量，按目标环境微调 cx（原文在最终布局中把目标尺寸从 0x808 调到 0x810 等）。

## PoC

```c
HBITMAP h = CreateBitmap(0x10, 0x2, 0x1, 0x8, NULL);
// !pool 实测（Win8.1 x64）: *<addr> size: 370 previous size: 10 (Allocated) *Gla5
//   Gla5 : GdiTAG_HMGR_LOOKASIDE_SURF_TYPE, Binary : win32k.sys
// 其它实测: cx=0x20/0x70/0x80 -> 0x370; 0x90 -> 0x390 (Gh15); 0xA0 -> 0x3B0 (Gh15)
//           cx=0x4A0 -> 0xBB0, 且 (0x4A0-0x80)*2+0x370 == 0xBB0
// 公式: size = (cx >= 0x80) ? (cx - 0x80) * 2 + 0x370 : 0x370
DeleteObject(h);   // 释放该池块
```

## 变体与关联

- **变体**：不同 `cy`/`planes`/`bpp`（如 32bpp 的位图）或不同 Windows 版本会得到不同 size，需按同一方法（泄露地址 + `!pool`）重新标定；大小 >0x808 时按页前分配方向落位（见关联布局卡）。
- **关联**：[[binary-pwn-kernel-win32k-pool-fengshui-seven-step-0x200-hole-layout-rules]]（七步池风水布局）、[[binary-pwn-kernel-lpszmenuname-registerclass-pool-size-formula-tagwnd-tagcls-offset]]（<0x370 的 lpszMenuName 分配器）、[[binary-pwn-kernel-gdi-bitmap-palette-pvscan0-arbitrary-rw]]（Bitmap SURFOBJ 任意读写与各版本地址泄露）、[[binary-pwn-kernel-ms16-098-cve-2016-3309-bfill-integer-overflow-pool-fengshui-bitmap-arbitrary-rw]]。

## 检测与防御

- 监控进程短时大量 `CreateBitmap`/`DeleteObject` 及异常位图尺寸序列（稀疏宽度、非绘图用途）；限制 GDI 句柄配额（`GDIProcessHandleQuota`）抑制大规模池喷。
- 版本缓解：较新 Windows 已限制/移除 `GdiSharedHandleTable` 的地址泄露，使“测量并精确布局”变难；复现利用需另找对象地址泄露（Accelerator table/ Palette 等）。
- 根因修复仍在上游漏洞（分配大小校验/越界）；池布局缓解（池隔离、随机化）可提高此类风水的难度。
