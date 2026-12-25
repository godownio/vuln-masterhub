---
id: defense-hardening-windows-close-445-135-139-smb-netbios-dcom
title: Windows 关闭 135/139/445 端口加固（MS17-010/WannaCry 防护）：NetBT\Parameters 写 SMBDeviceEnabled=0 并取消文件与打印机共享关 445、netsh 加 deny445 入站规则、dcomcnfg 关 DCOM 关 135、禁用 TCP/IP 上的 NetBIOS 关 139，netstat 复核
type: scenario
domain: defense
path: defense/hardening
technique: windows-disable-445-135-139-smb-netbios-dcom
tags:
- hardening
- windows
- smb
- netbios
- dcom
- ms17-010
- wannacry
- registry
- firewall
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1518
  verified_at: '2026-12-22T09:14:00+08:00'
  notes: 已对照原文核对：NetBT\Parameters 的 SMBDeviceEnabled=0、取消 Microsoft 网络的文件和打印机共享、netsh deny445 三行脚本（已去厂商提示语）、dcomcnfg 关分布式 COM 并删面向连接的 TCP/IP、禁用 TCP/IP 上的 NetBIOS、netstat 复核 135/139/445、开防火墙与补丁均与原文一致；厂商名与下载链接未入卡；12 张外链图未本地化，confidence=medium 合理
url: /docs/defense/hardening/defense-hardening-windows-close-445-135-139-smb-netbios-dcom/
draft: false
kb_aliases:
- 关闭 445 端口
- 关闭 135 端口
- 关闭 139 端口
- SMBDeviceEnabled
- 禁用 TCP/IP 上的 NetBIOS
- dcomcnfg 关闭 DCOM
- MS17-010 端口加固
- WannaCry 端口加固
---

## 一句话结论

WannaCry/MS17-010 这类 SMB 蠕虫靠 445（以及 135、139）传播：在 Windows 上用注册表 `HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters` 新建 DWORD `SMBDeviceEnabled=0` 并取消网卡上的「Microsoft 网络的文件和打印机共享」关闭 445，用 `netsh advfirewall` 加 deny445 入站规则，用 `dcomcnfg` 取消「在此计算机上启用分布式 COM」并删除「面向连接的 TCP/IP」默认协议关闭 135，在 IPv4 高级 WINS 设置里「禁用 TCP/IP 上的 NetBIOS」关闭 139，最后 `netstat -an | find` 复核 135/139/445 均已关闭，再开启防火墙并更新补丁。

## 原理

- 三个端口：445/TCP 是 SMB 文件共享端口（MS17-010 永恒之蓝的入口）；135 是 DCOM/RPC 的端点映射（RPC EPM）端口；139 是 NetBIOS Session Service（Windows 文件与打印机共享及 Samba 使用）。蠕虫在网内扫描 445 并利用 SMB 漏洞横向，关闭三端口可收缩传播面。
- 关闭 445 的三处设置（原文）：注册表 `NetBT\Parameters` 下的 `SMBDeviceEnabled` DWORD 值设为 0（原文特别强调名字写错就没有效果）；本地连接属性里取消勾选「Microsoft 网络的文件和打印机共享」；防火墙入站规则 deny445。
- 关闭 135（原文）：`dcomcnfg` → 组件服务 → 计算机 → 我的电脑属性 → 默认属性 → 取消「在此计算机上启用分布式 COM」；再在「默认协议」选项卡选中「面向连接的 TCP/IP」→ 删除/移除。
- 关闭 139（原文）：本地连接属性 → Internet 协议版本 4（TCP/IPv4）→ 属性 → 高级 → WINS → NetBIOS 设置 → 选「禁用 TCP/IP 上的 NetBIOS」。
- 加固与处置的关系（原文）：加固只对未感染的计算机有效，已感染主机加固无用，必须先按加密前手工清除流程处置。
- 代价：关闭 445/139 会失去 SMB 文件/打印机共享能力，域环境需评估后再实施。

## 触发条件

- Windows 主机（Win7 以上风险较高），需要阻断 SMB 蠕虫（MS17-010 类）横向传播。
- 终端/服务器不需要 SMB 文件共享、打印机共享等依赖 445/139 的能力，或已完成影响评估。
- 具备管理员权限修改注册表、网卡属性、防火墙与组件服务。
- 原文提示：XP 以上 / Server 2003 以上系统运行脚本需右键「以管理员权限运行」。

## 利用步骤

1. 关闭 445（注册表）：`regedit` → `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\NetBT\Parameters` → 新建 DWORD 值 `SMBDeviceEnabled`，数值设为 0（原文强调不要写错名字）。
2. 关闭 445（网卡）：本地连接属性 → 去掉「Microsoft 网络的文件和打印机共享」前的勾选。
3. 关闭 445（防火墙）：按原文脚本执行 netsh 命令（见 PoC）。
4. 关闭 135：运行 `dcomcnfg` → 组件服务 → 计算机 → 我的电脑 → 属性 → 默认属性 → 取消「在此计算机上启用分布式 COM」；默认协议 → 选中「面向连接的 TCP/IP」→ 删除。
5. 关闭 139：网络连接 → 本地连接属性 → Internet 协议版本 4（TCP/IPv4）→ 属性 → 高级 → WINS → 选中「禁用 TCP/IP 上的 NetBIOS」→ 确定。
6. 复核：`netstat -an | find "445"`、`netstat -an | find "139"`、`netstat -an | find "135"`，应无对应结果。
7. 启用系统自带防火墙。
8. 更新系统补丁（Windows Update 或安全厂商的补丁工具）。
9. 重启后再次复核端口与共享功能。

## PoC

```bat
:: 445 入站阻断（原文脚本去掉厂商提示语后的 netsh 三行）
netsh firewall set opmode enable
netsh advfirewall firewall add rule name="deny445" dir=in protocol=tcp localport=445 action=block
netsh firewall set portopening protocol=TCP port=445 mode=disable name=deny445

:: 复核 135/139/445 是否已关闭
netstat -an | find "445"
netstat -an | find "139"
netstat -an | find "135"
```

```text
注册表：HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters
        SMBDeviceEnabled (DWORD) = 0
关闭 135：dcomcnfg → 组件服务 → 计算机 → 我的电脑属性 → 默认属性 → 取消「在此计算机上启用分布式 COM」；
          默认协议 → 面向连接的 TCP/IP → 删除
关闭 139：IPv4 属性 → 高级 → WINS → NetBIOS 设置 → 禁用 TCP/IP 上的 NetBIOS
```

## 变体与关联

- 同文配套的加密前手工清除卡：[[defense-incident-response-wannacry-pre-encryption-manual-cleanup]]。
- WannaCry 行为链与 ATT&CK 映射：[[defense-incident-response-wannacry-behavior-chain-attack-mapping]]。
- 边界：端口加固不能替代补丁，且对已感染主机无效；关闭 445/139 会影响共享，域环境应评估；原文未涉及禁用 SMBv1、SMB 签名等补充措施。

## 检测与防御

- 检测：`netstat -an | find "445"`/`"139"`/`"135"` 是否仍有监听；注册表 `SMBDeviceEnabled` 是否存在且为 0；防火墙 deny445 规则是否存在；局域网内 445 扫描与大量 SYN_SENT。
- 防御：及时安装 MS17-010 等补丁；关闭不必要的 135/139/445；启用系统防火墙；安装杀毒软件并升级病毒库；不打开来历不明文件；谨慎使用 U 盘（建 autorun.inf 文件夹）；用安全厂商的漏洞免疫/检测工具自查。
