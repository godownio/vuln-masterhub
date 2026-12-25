---
id: code-analysis-reverse-anti-debug-python-stealer-blacklist-environment-gate-decoy-animation
title: Python 窃密器反沙箱门控：psutil 强杀分析工具进程 + 外部 IP/MAC/硬件 ID/用户名/主机名黑名单，命中即播放 GUI 诱饵动画退出
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: python-stealer-blacklist-environment-gate-decoy-animation
tags:
- anti-debug
- anti-sandbox
- anti-vm
- python
- psutil
- wmic
- malware-analysis
- evasion
- decoy
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1132
  verified_at: '2026-12-13T07:56:15+08:00'
  notes: 已对照原文与图16/17/18核对三路黑名单门控与诱饵动画；名单与流程一致；未复现样本
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-python-stealer-blacklist-environment-gate-decoy-animation/
draft: false
kb_aliases:
- 分析环境黑名单门控
- 进程黑名单强杀
- 沙箱用户名黑名单
- 硬件 ID 黑名单
- 出口 IP 黑名单
- 诱饵动画反分析
---

## 一句话结论

恶意 Python 窃密模块在收集数据前先做三路"黑名单正面校验"：`psutil.process_iter()` 枚举进程并直接 `kill()` 命中分析工具名单的进程；请求 IP 查询服务取出口 IP、用 `uuid.getnode()` 取 MAC，与内置 IP/MAC 黑名单比对；再用 `wmic csproduct get uuid` 取硬件 ID，连同用户名、计算机名与黑名单比对；任一命中则不执行窃密，改为用 tkinter 播放一段无害的猫动画作为诱饵后退出，让分析者误以为程序"正常启动又正常结束"。

## 原理

- **进程黑名单强杀而非仅检测**：`check_process()` 遍历 `psutil.process_iter()`，进程名小写后与名单比对（wireshark、fiddler、httpdebuggerui、processhacker、regedit、ida64、ollydbg、x32dbg、x96dbg、pestudio 等分析工具；vboxservice、vboxtray、vmtoolsd、vmwareuser、vgauthservice、vmacthlp、vmsrvc、vmusrvc、prl_cc、prl_tools、xenservice、qemu-ga、joeboxcontrol、ksdumper 等虚拟机/沙箱工具），命中即 `proc.kill()`，并用 `psutil.NoSuchProcess`/`AccessDenied` 兜住异常。杀进程既排除抓包/调试干扰，也向分析者施加成本。
- **出口 IP 与 MAC 黑名单**：`get_network()` 请求 IP 查询服务取本机出口 IP，`uuid.getnode()` 取 MAC 并格式化为 `xx:xx:...`，在 `blackListedIPS`/`blackListedMacs` 中命中即判为分析环境。出口 IP 能识别 NAT 背后的云沙箱与已知分析网段，MAC 名单里包含 VMware/VirtualBox/Hyper-V 的虚拟 OUI 段。
- **硬件 ID/用户名/主机名黑名单**：`get_system()` 执行 `WMIC.exe csproduct get uuid` 取硬件 UUID（取第 2 行去空白），`os.getenv('UserName')`、`os.getenv('COMPUTERNAME')` 取用户与计算机名，与 `blackListedHWIDS`/`blackListedUsers`/`blackListedPCNames` 比对。名单汇集了大量公开沙箱/分析环境的默认值（如 WDAGUtilityAccount、test、DESKTOP-NAKFFMT 一类默认主机名与固定硬件 UUID），沙箱不改默认镜像就会正面命中。
- **黑名单 vs 指纹推断**：本手法不推断"是不是虚拟机"，而是直接对照"已知分析环境清单"；对默认配置的自动化沙箱命中率极高，且三类证据（进程、网络出口、身份/硬件）互补。
- **诱饵行为**：门控失败时不报错、不静默退出，而是 `tkinter` 创建窗口、按帧循环播放 `cat_dance.gif` 动画（随机延迟用混淆表达式生成），维持"程序是正常娱乐/交易工具"的假象，同时避免"启动即退"暴露反分析意图。
- **为什么有效**：全部检查只依赖 `psutil`、`requests`、`wmic` 与标准库，成本低；命中后表现无害；沙箱默认用户名/主机名/硬件 ID 与虚拟网卡不易全部伪装。
- **边界**：名单之外的定制分析环境不受影响；杀进程需要权限，`AccessDenied` 时静默；IP 查询依赖出网，断网、代理或查询失败本身可作为异常信号；三路检查的进程枚举与 `wmic` 调用是强行为特征。

## 触发条件

- 样本在 Windows 上以 Python 脚本或 PyInstaller 可执行体运行，窃密逻辑位于 `is_allowed_session()` 通过之后；
- 主机可访问 IP 查询服务（否则 `get_network` 不可用，只能靠进程/身份两路）；
- 分析环境的进程名、出口 IP、MAC、硬件 UUID、用户名或计算机名任一落在内置名单中；
- 分析者未 hook/monkey-patch 相关函数、未改默认身份与环境。

## 利用步骤

1. 在第一个功能模块中实现 `is_allowed_session()`：`check_process()` 后，`get_network()` 或 `get_system()` 任一命中即返回 False；
2. `check_process()`：`psutil.process_iter()` 枚举进程名，命中黑名单即 `kill()`；
3. `get_network()`：请求 IP 查询服务取出口 IP；`uuid.getnode()` 取 MAC 并格式化；与 IP/MAC 黑名单比对；
4. `get_system()`：`wmic csproduct get uuid` 取硬件 ID，读取用户名与计算机名，与三类名单比对；
5. 返回 False 时调用 GUI 诱饵（tkinter + 本地 GIF 逐帧播放），不执行后续收集；
6. 全部通过后才进入 Telegram/浏览器/钱包/截屏等收集与外传（收集面见关联卡）。

## PoC

结构示意（名单为节选占位，不执行真实窃密）：

```python
import os, re, uuid, subprocess, psutil, requests

class Gate:
    kill_procs = {"wireshark.exe", "fiddler.exe", "ida64.exe", "x32dbg.exe",
                  "vmtoolsd.exe", "vboxservice.exe", "qemu-ga.exe"}
    bad_users = {"WDAGUtilityAccount", "test"}
    bad_hosts = {"DESKTOP-NAKFFMT", "WIN-5E07COS9ALR"}
    bad_hwids = {"00000000-0000-0000-0000-000000000000"}
    bad_ips = {"<analysis-net-ip>"}
    bad_macs = {"00:0c:29:00:00:00", "08:00:27:00:00:00", "00:50:56:00:00:00"}

    def check_process(self):
        for p in psutil.process_iter():
            if (p.name() or "").lower() in self.kill_procs:
                try: p.kill()
                except (psutil.NoSuchProcess, psutil.AccessDenied): pass

    def get_network(self):
        ip = requests.get("https://<ip-echo-service>/").text.strip()
        mac = ":".join(re.findall("..", "%012x" % uuid.getnode()))
        return ip in self.bad_ips or mac in self.bad_macs

    def get_system(self):
        out = subprocess.check_output(
            r"C:\Windows\System32\wbem\WMIC.exe csproduct get uuid",
            shell=True, stdin=subprocess.PIPE, stderr=subprocess.PIPE
        ).decode("utf-8", "ignore").split("\n")[1].strip()
        user = os.getenv("UserName"); host = os.getenv("COMPUTERNAME")
        return out in self.bad_hwids or user in self.bad_users or host in self.bad_hosts

    def is_allowed_session(self):
        self.check_process()
        return not (self.get_network() or self.get_system())
```

## 变体与关联

- 同类反沙箱卡：五维虚拟机指纹（进程/驱动/注册表/ACPI/MAC OUI/WMI）见 [[code-analysis-reverse-anti-debug-python-loader-multi-hypervisor-vm-detection]]；Windows 指纹组合与父进程校验见 [[code-analysis-reverse-anti-debug-windows-sandbox-fingerprint-parent-check]]；出口 IP 归属地门控见 [[code-analysis-reverse-anti-debug-ip-geolocation-country-sandbox-check]]。
- 诱饵/掩护手法：真实安装包掩护见 [[pentest-initial-access-trojanized-script-editor-multicomponent-dropper]]；本卡诱饵是纯 GUI 动画，用于解释"无恶意行为"。
- 名单可来自公开沙箱镜像默认值、云厂商出口网段、虚拟化 OUI；也可改为远程下发以便更新。
- 边界：名单是静态的，分析者改用户名/主机名/硬件 ID、清空虚拟网卡或改 MAC、换出口代理即可绕过；进程强杀还会因权限失败。

## 检测与防御

- 检测：Python 进程短时间枚举全部进程并调用 `terminate/kill`；同一进程随后执行 `wmic csproduct get uuid` 并向 IP 查询服务发起 DNS/HTTP 请求。
- 检测：Windows 上 Python 进程弹出 tkinter 窗口循环播放 GIF 且无业务窗口/网络行为，可作为诱饵行为特征。
- 防御：分析沙箱改默认用户名/主机名/硬件 UUID、隐藏或伪造虚拟 MAC、走独立出口；用 hook 让 `psutil`/`requests`/`wmic` 返回"物理机"结果；EDR 对进程强杀与 `wmic` 调用序列告警。
