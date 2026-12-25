---
id: binary-pwn-kernel-windows-self-ref-pte-remap-haldispatchtable-kaslr
title: Windows 自引用页表 PTE 重映射：改可控虚拟地址的 PTE 指向内核物理页（HalDispatchTable），把用户态写变成内核写并借固定 HAL 堆地址绕 KASLR
type: scenario
domain: binary
path: binary/pwn/kernel
technique: windows-self-ref-pte-remap-physical-kernel-write-kaslr
tags:
- windows
- kernel
- page-table
- pte
- self-ref
- haldispatchtable
- physical-memory
- kaslr
- smep
- exploit-primitive
- pwn
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V977
  verified_at: '2026-11-20T22:20:51+08:00'
  notes: 已对照原文与 16 张可用截图核对（原文 img/Windows-Physical\9.png 链接失效未下载，即「改 PTE 指向别的物理页」中间截图缺失，其余 01-08、10-17 均核对）：self-ref 0x1ED→0xFFFFF6FB7DBED000、1607 起随机化、HAL heap 0xffffffffffd00000/0xffd00000、Win7 x86 !pte 0x1000000 的 PDE C0600000/PTE C0800000/PTE 值 0x61CD5867 与物理 0x61cd5000、HalDispatchTable 物理 0x3f6f000+0x3fc、Win10 1903 四级表偏移与脚本计算一致、MiGetPteAddress +0x13/MiGetPdeAddress +0xc 均与原文一致；原文为 WinDbg 原理验证、未打通完整提权链，confidence=medium 与正文「原文性质」说明恰当。小问题：PoC 段示例 PTE 基址「FFFF91000000800」为 15 位十六进制（截图中为 FFFF810000008000 一类 16 位值），属排版笔误；开头「PAGE DIRECTOY」拼写笔误；均不影响技术内容。原文未声明受影响版本区间故未设 affected_versions，cve 留空正确。
url: /docs/binary/pwn/kernel/binary-pwn-kernel-windows-self-ref-pte-remap-haldispatchtable-kaslr/
draft: false
kb_aliases:
- Physical Address 利用
- Windows PTE 重映射
- Self-ref Entry
- PML4 self-ref 0x1ED
- 18446734158739722240
- HalDispatchTable 物理地址
- HAL heap 固定地址
- 18446744073706405888
- MiGetPteAddress
- MiGetPdeAddress
- SMBleeding 物理地址利用
- CVE-2018-1038 物理地址利用
---

## 一句话结论

Windows（尤其是 1607 之前）为所有进程使用固定的自引用页表项：x64 的 PML4 self-ref entry 为 0x1ED，对应虚拟地址 0xFFFFF6FB7DBED000（32 位在 PAGE DIRECTOY 中同理）。这使得给定任意虚拟地址都能算出其 PDE/PTE 所在的内核虚拟地址；内核漏洞利用中一旦获得改 PTE 或任意物理写的能力，就可以把用户可控虚拟地址的 PTE 物理帧改成内核目标页（如 `nt!HalDispatchTable` 所在物理地址），再通过该用户虚拟地址读写内核内存，把用户态写升级为内核任意写；`HAL.dll` 的 heap 自 Win2000 起固定在 0xffffffffffd00000（32 位 0xffd00000），可作为 KASLR 绕过锚点。

## 原理

- **页表结构**：x86 两级（PAGE DIRECTORY→PAGE TABLE，PDE/PTE 低位为属性位，高位为物理页帧）；PAE 引入 PDPT 与 NX；x64 四级（PML4→PDPT→PD→PT），虚拟地址按 12.9.9.9 位拆分，每级 512 项、每项 8 字节。
- **自引用页表项**：最高级页表中某一 entry 指回该表自身（32 位在 PAGE DIRECTORY，64 位在 PML4），Windows 未采用「每级都可自引用」的方案。这样页表页被预先映射到可计算的虚拟地址，任何虚拟地址的四级表项地址都能由公式 `Canonical_Address + (512G+1G+2M+4K)*entry + offset` 算出。Windows x64 使用的 self-ref entry 是 0x1ED，即 `0xFFFFF6FB7DBED000`。
- **PTE 重定向**：PTE 高位保存 4KB 物理页帧。修改某个用户虚拟地址的 PTE，把物理帧换成目标内核页的物理地址（虚拟地址与物理地址在页内偏移一致），此后对该用户虚拟地址的读写就落到目标物理页——包括内核代码/数据页。原文在 Win7 x86 上把 0x1000000 的 PTE 从物理 0x61cd5000 改到 `nt!HalDispatchTable` 所在的 0x03f6f000，然后通过 0x1000000 读出并改写 `hal!HaliQuerySystemInformation` 指针。
- **为什么能绕过 KASLR/SMEP**：自引用项位置固定（1607 之前），页表地址可算，不需要知道内核模块基址就能定位页表；HAL.dll 的 heap 虚拟地址固定（x64 0xffffffffffd00000、x86 0xffd00000），可作为定位内核对象的固定锚点。把内核页映射进用户可访问的虚拟地址后，用普通用户态写即可改内核数据，不涉及在用户空间执行内核代码，因此不受 SMEP「内核态不执行用户页」的直接限制；不过该技巧本身只是取得任意物理/内核读写原语，代码执行仍需后续劫持函数指针（如 HalDispatchTable）等步骤。
- **版本边界**：Windows 10 1607 起随机化 self-ref entry，固定自引用项的前提失效；Win10 1903 上 PTE 基址也是随机的，但 `nt!MiGetPteAddress` 在固定偏移 0x13 处编码 PTE 基址（`MiGetPdeAddress` 偏移 0xc），在已有内核代码读能力/基址泄露时可反推。原文在 Win7 x86 与 Win10 1903 x64 上分别用 WinDbg 验证了 PTE 字段与偏移计算。
- **原文性质**：这是 WinDbg 下的人工验证实验（修改 PTE 后观察同一虚拟地址内容变化），并非从某个漏洞打通到提权的完整利用；其价值在于给出 Windows 页表地址计算与 PTE 重定向这一内核利用后半段手法的具体偏移/结构，该手法在 SMBleeding（CVE-2020-0796 等）与 CVE-2018-1038 的利用研究中被使用。

## 触发条件

- 目标为未随机化 self-ref entry 的 Windows（1607 之前，如 Win7/2008 R2、Win8/2012、Win10 TH2 及更早）；1607+ 需要额外的 PTE 基址泄露手段。
- 攻击者已拥有内核漏洞带来的任意写/任意物理写能力，或能直接改写目标虚拟地址的 PTE（例如通过可控的内核写原语定位到页表页）。
- 可控虚拟地址已分配（如 `VirtualAlloc` 0x1000000 并写入数据），且知道目标内核页的物理地址（可经同样的任意物理读/页表读获得）。
- 实际利用需处理 TLB：修改 PTE 后旧地址可能仍缓存旧映射，通常换用未访问的新虚拟地址或触发 TLB 刷新；原文实验直接读取，未讨论该细节。

## 利用步骤

1. `VirtualAlloc` 一块可控虚拟地址（原文 0x1000000，PAGE_EXECUTE_READWRITE），写入可识别数据（0x41）。
2. 按 12.9.9.9 位拆分计算该虚拟地址 PML4/PDPT/PD/PT 的 entry 索引与字节偏移；结合 Windows 固定 self-ref entry（x64 0x1ED → 0xFFFFF6FB7DBED000）得到各级页表的虚拟地址（原文脚本见 PoC）。
3. 读取该虚拟地址的 PTE，确认其物理页帧；再定位目标内核页（如 `nt!HalDispatchTable`）的物理地址（`!pte 83f6f3fc` 显示物理 0x3F6F000+0x3fc）。
4. 把目标物理地址（含页内偏移）写回可控虚拟地址的 PTE，使两个虚拟地址映射到同一物理页。
5. 通过可控虚拟地址读写该物理页内容（原文成功读出 `hal!HaliQuerySystemInformation` 并改写），即获得对内核目标的读写。
6. 绕过 KASLR：在 1607 之前可用固定 HAL heap 虚拟地址（0xffffffffffd00000/0xffd00000）定位内核对象；Win10 上可结合 `MiGetPteAddress` 固定偏移 0x13 的 PTE 基址编码与已有泄露反推。

## PoC

原文给出的页表偏移计算脚本（x64 四级；x86 去掉了 PDPT/PML4 两级）：

```python
def calc_physical_64(virtual_addr):
    entry_size = 0x8
    shift_address = virtual_addr >> 12  # 4KB
    pte_offset = shift_address & 0x1ff
    shift_address = shift_address >> 9  # 512
    pde_offset = shift_address & 0x1ff
    shift_address = shift_address >> 9
    pdpt_offset = shift_address & 0x1ff
    shift_address = shift_address >> 9
    pml_offset = shift_address & 0x1ff
    print("entry: PML4: 0x%x PDPT: 0x%x PD: 0x%x PT: 0x%x" %
          (pml_offset, pdpt_offset, pde_offset, pte_offset))
    print("offset: PML4: 0x%x PDPT: 0x%x PD: 0x%x PT: 0x%x" %
          (pml_offset*entry_size, pdpt_offset*entry_size, pde_offset*entry_size, pte_offset*entry_size))
```

调试环境验证：Win7 x86 下 `!pte 0x1000000` 得到 PDE at C0600000 / PTE at C0800000，PTE 值 0x61CD5867（物理 0x61cd5000）；将其替换为目标内核页物理地址后，`db 0x1000000` 读到的即为内核页内容。Win10 1903 x64 下同一脚本算出的 PML4/PDPT/PD/PT 偏移与 `!pte` 输出一致，但 PTE 基址（如 FFFF91000000800）随机。

## 变体与关联

- Linux 侧的同类「页表重叠 → 任意物理读写」原语见 [[binary-pwn-kernel-dirty-pagetable-pmd-pte-overlap-physical-rw]]（double free 制造 PMD/PTE 重叠，与本卡靠 self-ref 计算 + 改 PTE 的路径不同）。
- 其它 PTE/physical RW 原语：[[binary-pwn-kernel-file-uaf-fcount-pte-overlap-dmaheap-physical-rw]]、[[binary-pwn-kernel-egg-hunter-physical-memory-scan]]。
- HalDispatchTable 劫持的完整 Windows LPE 链可参考 [[binary-pwn-kernel-cve-2015-0057-win32k-enablewndsbarrows-tagwnd-sbinfo-uaf-lpe]]、[[binary-pwn-kernel-cve-2018-8120-setimeinfoex-null-page-lpe]]；本卡提供的是在这些链中把任意写落到内核页的物理地址手法。
- 与该技巧常搭配的上游漏洞：CVE-2020-0796（SMBleeding）、CVE-2018-1038 的利用研究。

## 检测与防御

- 升级到 Windows 10 1607+（self-ref entry 随机化）；启用 HVCI/虚拟化安全，限制可执行页表篡改；保持内核补丁以消除提供任意写原语的漏洞。
- 检测：系统对用户虚拟地址 PTE 的异常改写（用户页指向内核物理页帧）、对页表页的内核写、对 `MiGetPteAddress`/`HalDispatchTable`/HAL heap 区域的异常访问；EPN/ETW 层面的页表完整性监控。
