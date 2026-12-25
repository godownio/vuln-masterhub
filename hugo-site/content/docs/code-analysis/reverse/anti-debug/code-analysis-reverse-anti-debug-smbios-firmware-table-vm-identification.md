---
id: code-analysis-reverse-anti-debug-smbios-firmware-table-vm-identification
title: 绕过 WMI 监控的固件表虚拟机识别：GetSystemFirmwareTable('RSMB') 解析 SMBIOS Type 1 的厂商与序列号判定 VMware
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: smbios-firmware-table-vm-identification
tags:
- anti-debug
- anti-vm
- sandbox-detection
- smbios
- dmi
- firmware
- windows
- wmi
- evasion
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1124
  verified_at: '2026-12-13T06:23:30+08:00'
  notes: 已对照原文与10张图核对：GetSystemFirmwareTable(RSMB) 解析 RawSMBIOSData/DMI Type 1、p[0x4]厂商/p[0x7]序列号小写匹配 vmware，与原文代码一致；图01为占位串SMBIOS、图02为伪装Red/OptiPlex的沙箱输出(窗口路径在Temp)。已修正卡内误称Red/OptiPlex为物理机的表述，改为两例均为沙箱输出(其一伪装机型模板)。无比赛名，未设版本。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-smbios-firmware-table-vm-identification/
draft: false
kb_aliases:
- GetSystemFirmwareTable 反虚拟机
- RSMB SMBIOS 解析
- DMI Type 1 检测 VM
- 主板序列号识别虚拟机
- 规避 WMI 检测的硬件指纹
- RawSMBIOSData
---

## 一句话结论

不调用 WMI，而是用 `GetSystemFirmwareTable('RSMB', 0, ...)` 直接取原始 SMBIOS 固件表，遍历 DMI 记录找到 Type 1（System Information），用字符串索引取出 Manufacturer 与 Serial Number，只要其中包含 `VMWARE` 等虚拟化厂商字样即判定为虚拟机；由于不做 WMI 查询，规避了 AV/EDR 对 WMI 敏感行为的监控（原文注明 WMI 版本还会产生敏感行为），实测微步、360 等云沙箱的 SMBIOS 输出呈现可识别的特征串。

## 原理

- **数据来源**：SMBIOS 表由固件（或虚拟化平台）填充，Windows 提供 `GetSystemFirmwareTable` 以 provider 签名 `'RSMB'`（Raw SMBIOS）读取整张表。返回缓冲区开头是 `RawSMBIOSData`（版本、DmiRevision、长度），其后是 `SMBIOSTableData`：一串 DMI 记录，每条以 `dmi_header { BYTE type; BYTE length; WORD handle; }` 开头，记录体后紧跟字符串集（多个 NUL 结尾字符串，以双 NUL 结束）。
- **遍历方式**：`p += h->length; while (*(WORD*)p) p++; p += 2;` 跳到下一条记录；Type 1 记录中偏移 0x4 是 Manufacturer 字符串索引、0x5 Product Name、0x6 Version、0x7 Serial Number。`dmi_string(dm, s)` 从记录体末尾的字符串区按索引跳过前 `s-1` 个字符串取值，因此不需要解析具体字段结构即可拿到厂商与序列号。
- **判定依据**：默认配置的 VMware 会把 Manufacturer 填成 `VMware, Inc.`、序列号带 `VMWARE` 字样；VirtualBox/QEMU 也有各自特征。云沙箱往往把 SMBIOS 统一填成占位串（如 `System manufacturer`、`System Serial Number`、`To be filled by O.E.M.`），这本身也是“非真实物理机”的指纹。
- **为什么用固件表而不是 WMI**：WMI 查询（`Win32_BaseBoard`/`Win32_DiskDrive`/`Win32_ComputerSystem`）需要管理员权限、会触发 COM/WMI 相关遥测，易被安全产品标记；`GetSystemFirmwareTable` 属于常规系统信息读取，特征更弱。两者读到的是同源数据，但采集路径不同。
- **边界**：虚拟化平台若伪造了 SMBIOS（VMware 可配置厂商/序列号，QEMU 可用 `-smbios type=1,...` 覆盖），字符串匹配失效；调用失败时按“非 VM”处理会漏判；字符串比较需忽略大小写并覆盖 VBOX/QEMU/Virtual 等变体。

## 触发条件

- 目标为 Windows，进程能调用 `GetSystemFirmwareTable`（权限取决于系统策略，失败时应静默回退，不影响主流程）。
- 虚拟化平台或沙箱的 SMBIOS 未做伪装，Type 1 的厂商/序列号包含虚拟化关键词或占位串。
- 检测逻辑位于恶意/正常行为的入口处，命中后走退出或伪装分支。

## 利用步骤

1. 调用 `GetSystemFirmwareTable('RSMB', 0, NULL, 0)` 获取所需缓冲区大小，再分配并第二次调用取数据。
2. 校验返回长度与 `RawSMBIOSData.Length`，定位 `SMBIOSTableData` 起点。
3. 按 `type/length/双 NUL` 规则遍历 DMI 记录，命中 Type 1 时用 `p[0x4]`/`p[0x7]` 取 Manufacturer/Serial Number 字符串。
4. 小写化后匹配 `vmware`、`vbox`、`virtual`、`qemu`、`system manufacturer` 等关键词，命中即判为 VM/沙箱并执行对抗分支。
5. 原文对比了微步与 360 两个云沙箱的 SMBIOS 输出：一例为 `Manufacturer: System manufacturer / Serial: System Serial Number` 等占位串（img01），另一例伪装成 `Red`/`OptiPlex` 机型模板（img02）；后者说明沙箱会伪造 SMBIOS，默认只匹配 vmware 的规则需按目标环境扩充关键词。

## PoC

```c
/* dmi_header / RawSMBIOSData 按 SMBIOS 规范定义；dmi_string 按索引跳过 NUL 分隔串 */
DWORD n = GetSystemFirmwareTable('RSMB', 0, NULL, 0);
BYTE* buf = (BYTE*)malloc(n);
if (!n || !GetSystemFirmwareTable('RSMB', 0, buf, n)) return FALSE;
RawSMBIOSData* sm = (RawSMBIOSData*)buf;
for (BYTE* p = sm->SMBIOSTableData; p < sm->SMBIOSTableData + sm->Length; ) {
    dmi_header* h = (dmi_header*)p;
    if (h->type == 1) {                       /* System Information */
        const char* man = dmi_string(h, p[0x4]);
        const char* sn  = dmi_string(h, p[0x7]);
        if (contains_ci(man, "vmware") || contains_ci(sn, "vmware")) { free(buf); return TRUE; }
    }
    p += h->length;
    while (*(WORD*)p) p++;                    /* 跳过字符串集，直到双 NUL */
    p += 2;
}
free(buf);
return FALSE;
```

## 变体与关联

- WMI 采集同源信息（`Win32_BaseBoard.SerialNumber`、`Win32_DiskDrive.Caption`、`Win32_ComputerSystem.Model`）的版本：逻辑相同，但会产生 WMI 敏感行为且通常需管理员权限。
- 注册表版本：`HKLM\System\CurrentControlSet\Services\Disk\Enum` 与 `Enum\IDE`/`Enum\SCSI` 下出现 `Ven_VMware&Prod_VMware_Virtual_S` 等磁盘枚举串，见 [[code-analysis-reverse-anti-debug-windows-sandbox-fingerprint-parent-check]]。
- 其他虚拟化指纹：CPUID hypervisor 位（[[code-analysis-reverse-anti-debug-cpuid-hypervisor-bit-intel-model-gate]]）、VMware Tools 文件与 I/O 端口（[[code-analysis-reverse-anti-debug-festi-vmware-backdoor-vpcext]]）。
- 边界：SMBIOS 可被虚拟化平台伪造；QEMU/KVM 可用 `-smbios type=1,manufacturer=...,serial=...` 覆盖，分析环境应同时处理固件表、注册表、CPUID 多路指纹。

## 检测与防御

- **检测**：监控对 `GetSystemFirmwareTable` 的调用（尤其 `'RSMB'` 后紧跟字符串小写化与关键词比较）；同一进程随后批量查询 WMI/注册表硬件键；固件表读取与网络外传行为相邻出现。
- **防御/分析环境**：给虚拟机配置可信的 SMBIOS 值（真实厂商/型号/序列号，避免占位串）；云沙箱模板避免使用 `System manufacturer`、`To be filled by O.E.M.` 等固定占位；启用 API 监控并在样本读取固件表时记录调用栈。
- **误判**：无独显的物理机、品牌机占位串可能导致样本误判为 VM，检测方应结合多路指纹而非单一字符串。
