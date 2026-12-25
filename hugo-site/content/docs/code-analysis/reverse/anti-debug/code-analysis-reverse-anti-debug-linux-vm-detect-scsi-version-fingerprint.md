---
id: code-analysis-reverse-anti-debug-linux-vm-detect-scsi-version-fingerprint
title: Linux 虚拟机识别与 QEMU 版本指纹：systemd-detect-virt/dmidecode 与 /proc/scsi/scsi INQUIRY 输出
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: linux-vm-detection-scsi-inquiry-version-fingerprint
tags:
- linux
- anti-vm
- vm-detection
- qemu
- vmware
- dmidecode
- scsi
- fingerprint
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V954
  verified_at: '2026-11-18T05:47:22+08:00'
  notes: 已对照原文与15张图逐张核对：图01/02/03/04确认dmidecode厂商串（VMware,Inc./VMware Virtual Platform、QEMU、Dell Inc.、Cloud）；图05-08确认systemd-detect-virt输出vmware/kvm/none/kvm；图09确认qemu_get_version引用hw/scsi/scsi-bus.c:450与scsi-disk.c:2247；图10确认VMware Virtual S/VMware SATA CD01；图11-13确认QEMU HARDDISK与DVD-ROM、qemu2.5.92 Rev2.5+、qemu2.2 DVD-ROM Rev2.2（ATA硬盘Rev显示0）；图14确认DELL PERC H330物理机；图15确认云主机QEMU DVD-ROM。修正：『Rev即QEMU版本』精确为DVD-ROM等设备Rev暴露版本、ATA硬盘可能显示0。原文qemu2.5.92/2.2为测试环境版本，非受影响版本，未set-versions正确。未验证点：未本机复现命令；sg3_utils触发未成功按原文记录。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-linux-vm-detect-scsi-version-fingerprint/
draft: false
kb_aliases:
- Linux 虚拟机检测
- systemd-detect-virt
- dmidecode 检测虚拟化
- /proc/scsi/scsi
- lsscsi QEMU 版本
- QEMU TARGET INQUIRY
- 虚拟化指纹
---

## 一句话结论

Linux 客户机内可用三条低成本途径判断自己是否在虚拟机中并识别 Hypervisor：`systemd-detect-virt` 直接返回 vmware/kvm/none；`dmidecode` 的 Manufacturer/Product Name 会暴露 VMware/QEMU/Cloud 等厂商串；`cat /proc/scsi/scsi` 或 `lsscsi` 读取 SCSI INQUIRY 数据，QEMU 客户机会显示 `QEMU HARDDISK`/`QEMU DVD-ROM`，其中 DVD-ROM 等设备的 Rev 字段可暴露 QEMU 版本（如 2.2、2.5+），可进一步做版本指纹。

## 原理

- **systemd-detect-virt**：通过 DMI、CPUID Hypervisor 位、容器运行时等多源信息识别虚拟化技术，检测到时返回 0 并输出技术名（vmware、kvm 等），物理机输出 `none`；`--vm`/`--container` 可限定只检测虚拟机或容器，普通用户即可运行。
- **dmidecode**：解码 DMI/SMBIOS 表。Hypervisor 通常会在系统信息中留下厂商特征：VMware 客户机为 `VMware, Inc.`、`VMware Virtual Platform`，QEMU 为 `QEMU`，物理机为真实 OEM（如 Dell Inc.），云主机常为 `Cloud` 或云厂商定制字符串。`dmidecode -s system-manufacturer` 只看一项，`dmidecode | grep -iE 'vmware|qemu|virtual'` 可快速筛选。dmidecode 需要 root。
- **SCSI INQUIRY 与 QEMU 版本**：QEMU 在实现 SCSI 设备时，`scsi_target_emulate_inquiry()` 会把标准 INQUIRY 数据填成固定厂商串：偏移 8 为 `QEMU    `、偏移 16 为 `QEMU TARGET     `、偏移 32 为 `qemu_get_version()` 的返回值（相关引用见 `hw/scsi/scsi-bus.c`、`hw/scsi/scsi-disk.c` 等）。Linux 内核在启动枚举设备时执行 INQUIRY 并把结果暴露在 `/proc/scsi/scsi`，所以 `Vendor`/`Model`/`Rev` 会显示为 `ATA/QEMU HARDDISK`、`QEMU/QEMU DVD-ROM`，DVD-ROM 的 `Rev` 即 QEMU 版本（qemu 2.5.92 显示 2.5+、2.2 显示 2.2；同环境 ATA 硬盘的 Rev 可能显示 0）。
- **不同环境的表现**：VMware 显示 `VMware Virtual S`、`VMware SATA CD01`；物理机显示真实硬盘/RAID/光驱型号（如 `DELL PERC H330 Adp`、`PLDS DVD+-RW`）；云主机往往也返回 kvm/QEMU 特征，说明其底层同样是虚拟化。
- **为什么有效**：这些信息来自 Hypervisor 给客户机呈现的硬件层，普通用户态样本无法在不 hook/伪造的情况下改变；`/proc/scsi/scsi` 又是内核缓存的可读接口，不需要 root 或特权指令。

## 触发条件

- 目标是 Linux 客户机，内核启用 SCSI 子系统（绝大多数发行版默认）。
- 能执行命令或读取 `/proc`（`systemd-detect-virt`、`cat /proc/scsi/scsi`、`lsscsi` 通常无需 root；dmidecode 需要 root）。
- 样本/红队希望在上线或执行载荷前判断是否处于分析沙箱、云主机或物理机。

## 利用步骤

1. 运行 `systemd-detect-virt`：输出 `vmware`/`kvm` 等表示在虚拟机中，`none` 倾向物理机；可用 `--vm`、`--container` 细分。
2. 用 `sudo dmidecode -s system-manufacturer` 或 `sudo dmidecode | grep -iE 'vmware|qemu|virtual'` 查看系统厂商串；VMware/QEMU/Cloud 等字符串可直接判定虚拟化。
3. 读取 SCSI 设备信息：`cat /proc/scsi/scsi` 或 `lsscsi`，检查 Vendor/Model/Rev：
   - `QEMU HARDDISK`、`QEMU DVD-ROM` 且 Rev 为 2.2/2.5+ 等 → QEMU 客户机，并泄露 QEMU 版本；
   - `VMware Virtual S`、`VMware SATA CD01` → VMware；
   - `DELL PERC H330`、真实光驱型号 → 更接近物理机。
4. 交叉验证多项信号（systemd-detect-virt + DMI + SCSI 型号 + 驱动/设备列表），避免单一伪造点误判。
5. 根据结果决定是否继续执行、延迟或切换规避策略。

## PoC

```bash
# 1) 直接识别虚拟化类型（无需 root）
systemd-detect-virt
# 输出示例：vmware / kvm / none

# 2) DMI 厂商串（需要 root）
sudo dmidecode -s system-manufacturer
sudo dmidecode | grep -iE 'vmware|qemu|virtual'

# 3) SCSI INQUIRY 信息：虚拟机型号与 QEMU 版本
cat /proc/scsi/scsi
lsscsi
# QEMU 示例：Vendor: QEMU  Model: QEMU DVD-ROM  Rev: 2.5+
# VMware 示例：Vendor: VMware  Model: VMware Virtual S  Rev: 1.0
```

## 变体与关联

- 经典 VMdetect 类手法（IN 指令访问 VMware 通讯端口、IDT/LDT/GDT/STR 检测、注册表键、时间差、虚拟硬件指纹）更老且部分失效；本卡基于 Linux 用户态可读接口，无需特权指令。
- 与 CPUID Hypervisor 位、VMware 后门指令（VPCEXT）、QEMU TCG 时序/指令差异等反 VM 检测卡互补：前者从硬件/CPU 层，本卡从 DMI/SCSI 主机信息层。
- 与 Linux 反沙箱卡（ptrace/TracerPid/LD_PRELOAD/资源特征）组合使用，可覆盖调试与虚拟化两类环境判断。

## 检测与防御

- 分析环境加固：定制 DMI/SMBIOS 字符串、隐藏 CPUID Hypervisor 位、修改或过滤 QEMU 版本字符串（需要 patch `qemu_get_version` 或 INQUIRY 响应）、避免使用默认 `QEMU HARDDISK`/`VMware Virtual S` 设备型号。
- 检测恶意环境探测：审计 `dmidecode`、`systemd-detect-virt`、读取 `/proc/scsi/scsi`、`lsscsi` 等命令；单条命令常见于运维，需结合样本行为与其他反分析动作共同判定。
- 防守方排查：若在云主机上发现样本执行这些命令后行为改变，应按“检测到虚拟化后规避”处理，转移到受控物理/定制化分析环境。
- 红队/恶意样本视角：优先使用无需 root 的 `systemd-detect-virt` 与 `/proc/scsi/scsi`，dmidecode 作为补充。
