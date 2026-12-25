---
id: code-analysis-reverse-anti-debug-registry-systemproductname-virtual-vm-check
title: 注册表 SystemProductName 含 "Virtual" 即判定虚拟机：读取 HKLM\SYSTEM\CurrentControlSet\Control\SystemInformation 的轻量反 VM 检查
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: registry-systemproductname-virtual-substring-vm-check
tags:
- anti-debug
- anti-vm
- vm-detection
- windows
- registry
- systemproductname
- evasion
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1183
  verified_at: '2026-12-13T19:41:06+08:00'
  notes: 已核对图片 43：RegOpenKeyExA 读 SYSTEM\CurrentControlSet\Control\SystemInformation 的 SystemProductName（REG_SZ），strstr Virtual 判 VM，打开/查询失败返回 0，与原文反编译一致。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-registry-systemproductname-virtual-vm-check/
draft: false
kb_aliases:
- SystemProductName 反虚拟机
- SystemInformation 注册表 VM 检测
- strstr Virtual 虚拟机判断
- 注册表产品名指纹
---

## 一句话结论

恶意样本打开 `HKLM\SYSTEM\CurrentControlSet\Control\SystemInformation` 读取 `SystemProductName`（REG_SZ），用 `strstr` 判断值中是否包含 `"Virtual"`：包含即判定当前为虚拟机并放弃后续行为，打开/查询失败或不包含则按物理机继续执行；VMware（"VMware Virtual Platform"）、VirtualBox（"VirtualBox"）等常见虚拟化平台的产品名都含该子串，因此一条注册表读取即可覆盖多数分析环境。

## 原理

- **数据来源**：Windows 的 `SystemInformation\SystemProductName` 保存固件/系统产品名，虚拟机监控器通常会把自己的产品名写进该值（如 "VMware Virtual Platform"、"VirtualBox"），物理机则为具体硬件/整机型号。
- **检查逻辑**（原文反编译）：
  - `RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\SystemInformation", 0, KEY_QUERY_VALUE, &h)` 失败 → 返回 0（按物理机处理）；
  - `RegQueryValueExA(h, "SystemProductName", 0, &type, data, &cb)` 失败 → 关闭句柄返回 0；
  - 成功后执行 `return strstr(data, "Virtual") != 0;`——只要产品名包含 "Virtual" 就返回真。
- **在样本中的作用**：该函数返回值用于门禁：判定为虚拟机时样本不继续解析 API/执行后续载荷，物理机才进入下一阶段，从而规避沙箱与自动分析。
- **为什么轻量有效**：不依赖 WMI、驱动枚举、进程扫描等易被沙箱伪造/监控的重手段，只读一次注册表；对分析人员手工搭建的默认命名虚拟机也经常命中。
- **局限**：只匹配字面 "Virtual"，产品名不含该词的虚拟化环境（自定义命名、部分云主机、Hyper-V 某些配置）会漏检；改注册表值或 hook 注册表 API 即可绕过。

## 触发条件

- 样本运行在 Windows。
- 当前环境 `SystemProductName` 含 "Virtual"（VMware/VirtualBox 默认命名等）→ 判定为虚拟机，样本退出或跳过后续行为。
- 注册表键不可读/值不存在时按物理机处理（原文实现）。

## 利用步骤

1. 以恶意样本视角：在启动早期读取该注册表值并做 `strstr("Virtual")` 判断，命中则直接返回/退出。
2. 以分析视角验证：在默认命名的 VMware/VirtualBox 中运行样本，观察其是否在门禁处退出；把虚拟机 `SystemProductName` 改为不含 "Virtual" 的值（如真实整机型号）后再次运行，观察后续行为是否展开。
3. 也可用 API 监控确认样本确实读取 `SystemInformation\SystemProductName`。

## PoC

```c
#include <windows.h>
#include <string.h>

int is_vm_by_system_product_name(void) {
    HKEY h;
    DWORD type = REG_SZ, cb = 260;
    char data[260] = {0};
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Control\\SystemInformation",
            0, KEY_QUERY_VALUE, &h))
        return 0;                                   /* 打不开按物理机 */
    if (RegQueryValueExA(h, "SystemProductName", 0, &type,
            (BYTE *)data, &cb)) {
        RegCloseKey(h);
        return 0;
    }
    RegCloseKey(h);
    return strstr(data, "Virtual") != 0;            /* 含 Virtual 即判 VM */
}
```

## 变体与关联

- 变体：同键下还有 `SystemManufacturer`/`SystemFamily` 等值可做组合判断；也可扩展匹配 "VMware"、"VirtualBox"、"QEMU" 等子串。
- 关联：[[code-analysis-reverse-anti-debug-license-value-vm-detection]]（`ZwQueryLicenseValue` 查 `Kernel-VMDetection-Private`）、[[code-analysis-reverse-anti-debug-domain-join-vbox-driver-check]]（VBox 驱动/域环境检查）、[[code-analysis-reverse-anti-debug-python-loader-multi-hypervisor-vm-detection]]（多 hypervisor 指纹组合）——均为启动期反 VM 门禁的不同指纹来源。
- 关联：[[code-analysis-reverse-windows-bat-recon-encrypted-multipart-c2-downloader]]——命中/未命中该门禁的后继行为（信息收集与 C2）。

## 检测与防御

- 检测：样本静态/动态行为中出现对 `SYSTEM\CurrentControlSet\Control\SystemInformation` 的读取，尤其是读取 `SystemProductName` 后紧跟字符串比较或分支退出。
- 检测：样本在虚拟机中“无行为”、在改过产品名的物理机/虚拟机中行为展开，是典型反 VM 门禁信号。
- 防御/分析绕过：修改虚拟机 `SystemProductName` 为不含 "Virtual" 的真实型号；hook `RegQueryValueExA/W` 返回伪造值；结合其他反 VM 检查判断样本完整行为。
- 防御：该手法本身只用于规避分析，对生产环境威胁有限；EDR 可将“读取 SystemInformation 后异常退出/解密载荷”的序列作为可疑信号。
