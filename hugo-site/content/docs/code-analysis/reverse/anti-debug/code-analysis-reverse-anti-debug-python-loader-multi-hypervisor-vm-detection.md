---
id: code-analysis-reverse-anti-debug-python-loader-multi-hypervisor-vm-detection
title: Python 加载器五维虚拟机检测：VM 进程枚举 + 驱动/安装目录文件 + VBoxGuest/ACPI 注册表 + MAC OUI + WMI 厂商型号，任一命中不执行载荷
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: python-loader-multi-hypervisor-vm-fingerprint-check
tags:
- anti-debug
- anti-vm
- anti-sandbox
- windows
- python
- psutil
- wmi
- malware-analysis
- loader
- evasion
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1045
  verified_at: '2026-12-10T14:42:17+08:00'
  notes: 已对照原文与17张图核对；进程/文件/注册表/ACPI/MAC OUI 清单逐项与字节码一致，WMI 分支为局部名推断已在卡内标注；修正 ControlSet001 注册表键笔误；未复核 WMI 具体判定条件
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-python-loader-multi-hypervisor-vm-detection/
draft: false
kb_aliases:
- _0xvmcheck
- Python 反虚拟机
- generated_client.py 反沙箱
- VBoxGuest 注册表检测
- ACPI DSDT VBOX 检测
- VM 进程枚举
- MAC OUI 虚拟机检测
- WMI 厂商型号检测
---

## 一句话结论

一个 Python（PyInstaller 打包）恶意加载器在执行真实载荷前，由 `_0xvmcheck()` 串联五项虚拟机指纹：`psutil` 枚举 VM 工具进程（vmtoolsd/vmwaretray/vboxservice/xenservice/qemu-ga/prl_cc）、检查 Guest Additions 驱动文件与安装目录（VBoxMouse.sys、vm3dgl.dll、VMware Tools、VirtualBox Guest Additions）、读取 VBoxGuest 服务键与 ACPI DSDT/FADT 中的 `VBOX__` 标识、比对网卡 MAC 的虚拟化 OUI 前缀（00:0C:29、00:1C:14、00:50:56、08:00:27），并通过 WMI 读取厂商/型号/CPU 厂商/虚拟化状态；任一维度命中即不分发后续载荷，把自动化分析环境挡在恶意行为之前。

## 原理

- **进程维度**：在 `check_vm_processes` 中以常量元组保存各 hypervisor 的用户态工具进程名——`vmtoolsd.exe`/`vmwaretray.exe`（VMware Tools）、`vboxservice.exe`（VirtualBox Guest Additions）、`xenservice.exe`（Xen）、`qemu-ga.exe`（QEMU Guest Agent）、`prl_cc.exe`（Parallels）。`psutil.process_iter()` 遍历进程名比对，命中即判定处于 VM。
- **文件维度**：`check_vm_files` 用 `os.path.exists` 检查 `C:\Windows\System32\drivers\VBoxMouse.sys`、`C:\Windows\System32\drivers\vm3dgl.dll`（VMware SVGA 3D 驱动）以及 `C:\Program Files\VMware\VMware Tools`、`C:\Program Files\Oracle\VirtualBox Guest Additions` 两个安装目录；只读文件属性、不需要特权，也不触碰虚拟化 API，低噪。
- **注册表维度**：`check_vm_registry` 用 `winreg` 查询 `SYSTEM\ControlSet001\Services\VBoxGuest`（Guest Additions 服务）及 `HARDWARE\ACPI\DSDT\VBOX__`、`HARDWARE\ACPI\FADT\VBOX__`——VirtualBox 会在 ACPI 表标识（DSDT/FADT）中留下 `VBOX__` 厂商串，这是文件与进程之外的第三个独立证据面；ACPI 标识由固件提供，普通用户难以在 Guest 内伪造。
- **网络维度**：`check_vm_network` 取各网卡 MAC，与虚拟化厂商 OUI 前缀比对：`00:0C:29`、`00:1C:14`、`00:50:56`（VMware 的三个 OUI 段）、`08:00:27`（VirtualBox）。OUI 是 IEEE 分配给厂商的前 24 位，物理网卡不会使用这些前缀。
- **WMI 维度**：`get_wmi_system_info` 中出现的局部名 `hv_status`、`cpu_vendor`、`manuf`、`model` 表明样本经 `wmi` 模块查询 `Win32_ComputerSystem`（Manufacturer/Model）与处理器厂商等字段，用于识别 VMware/VirtualBox 的厂商型号串与 Hyper-V 虚拟化状态；WMI 值同时可作为后续反沙箱判断的补充证据。
- **为什么要多维度**：单项检查都容易被沙箱伪造或隐藏（改 MAC、卸载 Tools、改名进程、伪造注册表），但五类证据同时覆盖用户态进程、磁盘文件、注册表/ACPI、二层网络标识与 WMI 硬件描述，分析环境要全部伪装成本显著提高；而 Python 实现这些检查只需标准库加 `psutil`/`wmi` 两个纯 Python 依赖，免编译、易改配置。
- **边界**：五维检查全部在用户态读取，分析者可用 hook/monkey-patch 让各函数返回"物理机"结果；进程名、OUI、ACPI 标识均可被高级沙箱伪造。反检测本身也是强行为特征（短时间遍历进程、读 ACPI 注册表、查 WMI），容易被 EDR 规则捕获。

## 触发条件

- 样本以 PyInstaller 打包的 Python 3.11 可执行体在 Windows 运行，加载器主逻辑（下载/释放下一阶段）位于 `_0xvmcheck()` 通过之后。
- 主机安装了任一 hypervisor 的增强工具或处于 VM 中：Guest Additions/VMware Tools 进程或文件、VBoxGuest 服务、VBOX__ ACPI 标识、虚拟 OUI 网卡、WMI 厂商串，任一存在即被识别。
- 主逻辑还依赖其他门控（如查询出口 IP 国家后排除特定国家、AppData 目录可用），这些门控与 VM 检测串联执行。
- 分析者未对检测函数做 hook/patch，且沙箱环境暴露了上述任一指纹。

## 利用步骤

1. 加载器启动后先执行 `_0xvmcheck()`，内部依次调用 `get_wmi_system_info`、`check_vm_processes`、`check_vm_files`、`check_vm_registry`、`check_vm_network`。
2. 进程检查：`psutil.process_iter(['name'])` 与常量名单比对，命中返回真。
3. 文件检查：对驱动文件与安装目录逐一 `os.path.exists`，命中返回真。
4. 注册表检查：`winreg.OpenKey` 打开 VBoxGuest 服务键与 ACPI DSDT/FADT 下的 `VBOX__` 子键，任一存在返回真。
5. 网络检查：遍历网卡 MAC，取前 3 字节与 OUI 常量比对，命中返回真。
6. WMI 检查：`wmi.WMI()` 查询系统厂商/型号与 CPU 厂商、虚拟化状态，命中虚拟化特征返回真。
7. 任一维度返回真时，加载器直接结束（不下载、不落地、不写自启动）；全部通过后才继续后续投递逻辑（AppData 落地、注册表 Run 自启动、下载并拉起下一阶段远控）。

## PoC

```python
# 五维 VM 指纹检测框架（按样本反编译结构重写的最小示意，未执行）
import os, winreg, psutil, uuid, wmi

VM_PROC = ('vmtoolsd.exe', 'vmwaretray.exe', 'vboxservice.exe',
           'xenservice.exe', 'qemu-ga.exe', 'prl_cc.exe')
VM_FILES = (r'C:\Windows\System32\drivers\VBoxMouse.sys',
            r'C:\Windows\System32\drivers\vm3dgl.dll',
            r'C:\Program Files\VMware\VMware Tools',
            r'C:\Program Files\Oracle\VirtualBox Guest Additions')
VM_REG = (r'SYSTEM\ControlSet001\Services\VBoxGuest',
          r'HARDWARE\ACPI\DSDT\VBOX__',
          r'HARDWARE\ACPI\FADT\VBOX__')
VM_OUI = ('00:0c:29', '00:1c:14', '00:50:56', '08:00:27')

def _0xvmcheck():
    if any(p.info['name'].lower() in VM_PROC for p in psutil.process_iter(['name'])):
        return True
    if any(os.path.exists(f) for f in VM_FILES):
        return True
    for key in VM_REG:
        try:
            winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key).Close()
            return True
        except OSError:
            pass
    mac = ':'.join(f'{b:02x}' for b in uuid.getnode().to_bytes(6, 'big'))
    if mac[:8] in VM_OUI:
        return True
    for cs in wmi.WMI().Win32_ComputerSystem():
        if any(s in (cs.Manufacturer or '') + (cs.Model or '')
               for s in ('VMware', 'VirtualBox', 'Xen', 'QEMU', 'Parallels')):
            return True
    return False
```

说明：函数名、常量元组与比对方式按反编译字节码还原；原文未给出完整源码（部分函数反编译失败），WMI 分支的具体判定条件以 `hv_status`/`cpu_vendor`/`manuf`/`model` 局部名推断，PoC 未执行。

## 变体与关联

- 变体：与 [[code-analysis-reverse-anti-debug-domain-join-vbox-driver-check]] 相比，两者都检查 VBox 驱动文件，但本卡是进程/文件/注册表/ACPI/MAC/WMI 五维组合且覆盖 VMware/VBox/Xen/QEMU/Parallels 五家 hypervisor，不含域加入检查。
- 变体：与 [[code-analysis-reverse-anti-debug-silverfox-vmtools-mac-mouse-checks]] 相比，SilverFox 用 VMware Tools 目录 + MAC OUI + 鼠标轮询 + 文件标记，本卡额外覆盖注册表 VBoxGuest 服务与 ACPI DSDT/FADT 的 `VBOX__` 标识、多 hypervisor 进程清单和 WMI 厂商字段，且为 Python 实现。
- 变体：与 [[code-analysis-reverse-anti-debug-process-name-hash-shift-xor]] 相比，后者把进程名哈希化以隐藏名单，本卡直接保存明文进程名元组，静态可读性更强。
- 关联：同一加载器还叠加出口 IP 国家门控（`blocked_countries` 黑名单命中即退出，机制同 [[code-analysis-reverse-anti-debug-ip-geolocation-country-sandbox-check]] 的相反配置）、bat 延迟自删除与 HKCU Run 持久化，均在 VM 检查通过后才执行。
- 边界：Python 依赖 `psutil`/`wmi` 模块（PyInstaller 打包进 CArchive），分析时可从 PYZ 解出 `generated_client.pyc` 后反编译还原清单；hook 任一维度返回假值即可绕过。

## 检测与防御

- 检测（静态）：PyInstaller 解包后搜索 `vmtoolsd`/`vboxservice`/`qemu-ga`/`prl_cc` 等进程名元组、`VBoxMouse.sys`/`vm3dgl.dll` 路径、`VBoxGuest`/`VBOX__` 注册表键、OUI 前缀 `00:0c:29`/`00:50:56`/`08:00:27`，以及 `_0xvmcheck`/`check_vm_processes`/`check_vm_files`/`check_vm_registry`/`check_vm_network` 命名；`psutil`+`wmi`+`winreg` 的组合导入本身即可作为可疑信号。
- 检测（动态）：进程启动早期短时间枚举全部进程、读取 ACPI/服务注册表、查询 WMI 厂商字段后立即退出且无网络行为，是反沙箱的典型模式。
- 防御（分析侧）：沙箱隐藏 Guest Additions 进程与文件、伪造物理网卡 OUI、提供真实 ACPI 表、改名调试工具；对 `_0xvmcheck` 各函数做 monkey-patch 返回 False 后观察后续投递行为。
- 防御（生产侧）：EDR 对"非系统进程枚举全部进程 + 读 HKLM ACPI/VBox 键 + WMI 查询后退出"的行为链告警；企业主机不安装虚拟化增强工具、物理机部署降低被误判概率；NetSupport 等远控域名/端口出站管控与 Run 键监控用于拦截检查通过后的下一阶段。
