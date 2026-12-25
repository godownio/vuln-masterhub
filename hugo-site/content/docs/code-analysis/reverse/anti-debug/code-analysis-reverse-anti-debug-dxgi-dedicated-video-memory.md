---
id: code-analysis-reverse-anti-debug-dxgi-dedicated-video-memory
title: DXGI 枚举显卡专用显存识别云沙箱：所有适配器 DedicatedVideoMemory 均不超过 1GB 即判定虚拟机
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: dxgi-dedicated-video-memory-sandbox-check
tags:
- anti-debug
- anti-vm
- sandbox-detection
- windows
- dxgi
- d3d11
- gpu
- hardware-fingerprint
- evasion
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1124
  verified_at: '2026-12-13T06:23:46+08:00'
  notes: 已对照原文核对：D3D11CreateDevice(HARDWARE)+CreateDXGIFactory+EnumAdapters 循环读 DXGI_ADAPTER_DESC.DedicatedVideoMemory，任一适配器大于1GB 即 lowMemoryGPU=FALSE，否则返回 TRUE 判 VM；与原文代码逐行一致。原文测试结论(阿里云/VT/微步/360/奇安信)仅针对电源管理项，未实测显存检查，卡内已按 medium 标注，成立。无比赛名，未设版本。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-dxgi-dedicated-video-memory/
draft: false
kb_aliases:
- 显存大小反虚拟机
- DedicatedVideoMemory 检测
- IDXGIAdapter 枚举显卡
- GPU 指纹沙箱检测
- D3D11CreateDevice 环境检测
---

## 一句话结论

用 `D3D11CreateDevice` + `CreateDXGIFactory` + `EnumAdapters` 枚举全部显卡适配器，读取 `DXGI_ADAPTER_DESC.DedicatedVideoMemory`：只要存在任意一块适配器的专用显存超过 1GB 就认为运行在真实物理机，全部适配器都不超过 1GB（云沙箱/虚拟机通常只暴露基础/虚拟显示适配器，显存为 0 或很小）则判定为虚拟环境并执行对抗分支。

## 原理

- **采集路径**：`D3D11CreateDevice(NULL, D3D_DRIVER_TYPE_HARDWARE, ...)` 初始化设备后，`CreateDXGIFactory(__uuidof(IDXGIFactory), ...)` 创建工厂，循环 `EnumAdapters(i, &adapter)` 直到 `DXGI_ERROR_NOT_FOUND`；对每个适配器 `GetDesc(&adapterDesc)` 取 `DedicatedVideoMemory`（专用显存字节数）。
- **判定逻辑**：原文把所有适配器默认视为“低显存”（`lowMemoryGPU = TRUE`），任一适配器 `DedicatedVideoMemory / 1024 / 1024 > 1024`（即 >1GB）则置为 FALSE；最终返回 TRUE 表示这是低显存环境（云沙箱/VM）。真实物理机一般至少有一块集成显卡/独显的专用显存超过 1GB。
- **为什么有效**：云沙箱与虚拟机常使用 Microsoft Basic Display Adapter、QEMU stdvga 等虚拟显示设备，DXGI 报告的专用显存为 0 或远小于 1GB；`D3D11CreateDevice(HARDWARE)` 成功并不能证明有真实 GPU（WARP/软件栈与虚拟适配器也能创建成功），必须看适配器描述里的显存数值。
- **组合价值**：显存属于硬件资源指纹，与 CPU 核心数/物理内存/磁盘容量（见关联卡）互补；沙箱可以通过调大 CPU/内存参数伪装，但伪造 DXGI 专用显存的成本更高。
- **边界**：无独显的物理服务器/瘦客户端/部分云主机本身显存就小，会误判；RDP/远程会话或驱动异常时 `GetDesc` 可能失败或返回虚拟适配器；WARP 软件适配器可能出现在枚举结果中，需按 `VendorId`/`Description` 过滤；原文未给出该检查在具体沙箱上的实测结果（测试表仅针对电源管理项），置信度按中等处理。

## 触发条件

- 目标为 Windows 且可加载 d3d11/dxgi（云沙箱通常具备基础图形栈；无图形栈时该检查自然失败，可回退）。
- 虚拟环境使用低显存的虚拟/基础显示适配器，未做 GPU 直通或显存伪装。
- 检测位于载荷释放或外联之前，作为环境门的一部分。

## 利用步骤

1. 用 `D3D11CreateDevice(NULL, D3D_DRIVER_TYPE_HARDWARE, ...)` 创建设备，失败则放弃该检查或按非 VM 处理。
2. `CreateDXGIFactory` 创建工厂，循环 `EnumAdapters` 收集所有适配器的 `DXGI_ADAPTER_DESC`。
3. 统计 `DedicatedVideoMemory`：任一适配器大于 1GB 即标记为非低显存；同时记录 `Description`/`VendorId` 便于区分虚拟适配器。
4. 全部适配器均不超过 1GB 时判为云沙箱/VM，进入对抗分支（退出、伪装或延迟执行）。
5. 与电源管理、温度、固件表等其它指纹组合，避免单一显存判据误判。

## PoC

```c
BOOL checkGPUMemory() {
    ID3D11Device *dev = NULL, *ctx = NULL;
    D3D_FEATURE_LEVEL fl;
    if (FAILED(D3D11CreateDevice(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0,
                                 NULL, 0, D3D11_SDK_VERSION, &dev, &fl, &ctx)))
        return FALSE;                         /* 无图形栈，交由其它检查处理 */

    IDXGIFactory* factory = NULL;
    CreateDXGIFactory(__uuidof(IDXGIFactory), (void**)&factory);
    IDXGIAdapter* adapter = NULL;
    BOOL lowMem = TRUE;
    for (UINT i = 0; factory->EnumAdapters(i, &adapter) != DXGI_ERROR_NOT_FOUND; ++i) {
        DXGI_ADAPTER_DESC desc;
        if (SUCCEEDED(adapter->GetDesc(&desc))) {
            if (desc.DedicatedVideoMemory / 1024 / 1024 > 1024) lowMem = FALSE;
        }
        adapter->Release();
    }
    factory->Release(); if (ctx) ctx->Release(); if (dev) dev->Release();
    return lowMem;                            /* TRUE -> 云沙箱/VM */
}
```

## 变体与关联

- 硬件资源家族：CPU 核心数（`GetSystemInfo.dwNumberOfProcessors`）、物理内存（`GlobalMemoryStatusEx`）、物理磁盘容量（`\\.\PhysicalDrive0` + `IOCTL_DISK_GET_LENGTH_INFO`）与显存组合成“资源过小判定沙箱”的多路门，见 [[code-analysis-reverse-anti-debug-silverfox-installer-vm-detection]]、[[code-analysis-reverse-anti-debug-windows-sandbox-fingerprint-parent-check]]。
- 电源管理 `GetPwrCapabilities` 的 S1–S4/ThermalControl 缺失也是虚拟化资源指纹，见 [[code-analysis-reverse-anti-debug-qemu-tcg-anti-vm-tb-atomicity-unaligned-simd]]。
- 边界：无独显物理机误判、WARP/远程桌面适配器干扰、驱动缺失导致检查失效；分析环境可通过 GPU 直通或伪造适配器描述规避。

## 检测与防御

- **检测**：样本启动早期调用 `D3D11CreateDevice`/`CreateDXGIFactory` 且不进行任何渲染，随后对 `DedicatedVideoMemory` 做阈值比较，属于典型环境指纹行为；结合后续的退出/外联可确认。
- **分析环境**：为沙箱虚拟机提供 GPU 直通，或在 DXGI 层 hook `GetDesc` 返回符合物理机特征的显存值；保持虚拟机显示适配器描述接近真实硬件。
- **样本识别**：搜索同时出现 D3D11/DXGI 导入、`EnumAdapters` 循环与固定 1GB 阈值的代码模式，可作为反分析载荷的候选特征。
