---
id: defense-detection-darkpulsar-cdp-smbsession-security-blob-constant
title: DarkPulsar C2 流量指纹：SMB 445 Session Setup AndX 的 Security Blob 前两 DWORD 之和为 0x3BA6814F（响应校验 0xA13C82E、关联常量 0xAA64F13D），出自管理模块 CDPClient::PerformSetupSession 的 crypto session setup
type: scenario
domain: defense
path: defense/detection
technique: darkpulsar-cdp-session-setup-smb-security-blob-constant-fingerprint
tags:
- defense
- detection
- windows
- darkpulsar
- c2
- smb
- 445
- session-setup
- security-blob
- traffic-fingerprint
- wireshark
- nsa
- danderspritz
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1416
  verified_at: '2026-12-20T09:00:14+08:00'
  notes: 已对照原文及图2、图3核对：反编译片段中 0x3BA6814F、0xAA64F13D、0xA13C82E、CDPClient::PerformSetupSession/SendRecv 及 SMB Session Setup AndX(0x73) Security Blob 04d647334bab5e084a7d1d3b728c7d91、0x3347d604+0x085eab4b=0x3BA6814F 均与原文一致；图4/图5 支撑 Protocol=SMB/TargetPort=445 与 DisableSecurity/Processlist 描述。PoC 为按原文常量编写的判定脚本示例，非原文代码。
url: /docs/defense/detection/defense-detection-darkpulsar-cdp-smbsession-security-blob-constant/
draft: false
kb_aliases:
- DarkPulsar 流量检测
- DarkPulsar security blob 指纹
- 1000767823
- 2858742077
- 169068590
- CDPClient::PerformSetupSession
- CDPProtocolHandler::SendRecv
- sipauth32 流量识别
---

## 一句话结论

SMB 模式的 DarkPulsar 把 C2 会话建立藏进 SMB Session Setup AndX（TCP 445）的 Security Blob：Blob 前两个小端 DWORD 之和恒等于 0x3BA6814F（抓包样本 `04d647334bab5e08...` 中即 0x3347d604 + 0x085eab4b = 0x3BA6814F）；这是管理模块 Darkpulsar-1.1.0 的 `CDPClient::PerformSetupSession` 在 "Performing crypto session setup" 里构造的 16 字节握手，响应需满足两 DWORD 之和为 0xA13C82E，另一常量 0xAA64F13D 参与头字段异或。按这两个和式常量即可在流量的 SMB 会话建立报文中识别 DarkPulsar。

## 原理

- **为什么 C2 出现在 SMB Session Setup 里**：DarkPulsar 在 lsass 的认证包路径（`SpAcceptLsaModeContext` 钩子）上收发 C2，管理端（FuzzBunch 的 DarkPulsar 插件）可选 SMB/NBT/SSL/RDP 等协议与端口通信；选 SMB 时（原文截图参数 Protocol=SMB、TargetPort=445），C2 报文就复用了正常的 SMB 会话建立流程，表现为系统进程的 445 流量。
- **管理模块里的握手构造（原文图 2，Darkpulsar 管理模块反编译片段）**：日志 `"[+] - Performing crypto session setup\n"` 之后，函数（错误日志标注为 `CDPClient::PerformSetupSession`，经 `CDPProtocolHandler::SendRecv` 收发）先 `sub_402B70(pbBuffer, 4u)` 生成第一个 4 字节值，然后
  `*(DWORD*)(pbBuffer + 4) = 0x3BA6814F - *(DWORD*)pbBuffer`，
  使前两个 DWORD 之和恒为 0x3BA6814F；再令 `v4 = d0 ^ (0x3BA6814F - d0)`，用 v4 异或头字段并用 `v4 ^ 0xAA64F13D` 填另一字段；发送 16 字节后校验响应：长度 >= 16 且 `*v25 + v25[1] == 0xA13C82E` 才算成功（失败会打印 `CDPProtocolHandler::SendRecv Failed (0x%x)`）。
- **抓包印证（原文图 3，Wireshark，标注 "Packet 6 - success attack"）**：SMB Session Setup AndX Request（0x73），TCP 目的端口 445（样本 192.168.56.104:1502 → 192.168.56.103:445，Len 150），Security Blob 为 `04d647334bab5e084a7d1d3b728c7d91`：小端解析前 4 字节 = 0x3347d604、次 4 字节 = 0x085eab4b，二者相加正好 0x3BA6814F（图注 "const for manipulating DaPu"）。报文 Native OS 字段为 Windows 2000 2195、LAN Manager Windows 2000 5.0。
- **发现史与为何有效**：研究人员先在泄露框架的管理模块中发现"用于加密 C2 与植入之间流量的常数"，据这些常数构造检测器，几个月后据此发现 DarkPulsar 后门（32/64 位）。会话建立握手是管理端与后门之间每次 SMB 模式通信的必经步骤，和式约束与随机填充等价于 32 位校验：随机 SMB 报文两个 DWORD 之和恰好等于 0x3BA6814F 的概率约 2^-32。
- **边界**：SMB 签名/加密（如 SMB3 加密）后 Security Blob 不可见；DarkPulsar 改走 SSL/RDP/NBT 模式时需要在对应协议的解密/解封装数据里找同样常量；管理模块与后门若更新常量则该指纹失效（版本相关）。

## 触发条件

- 目标已被植入 DarkPulsar（sipauth32.tsp），管理端以 SMB 协议、目标端口 445 与后门建立会话（即会执行 `CDPClient::PerformSetupSession` 的 crypto session setup）。
- 有流量侧观测：pcap / Zeek / NDR / IDS 能看到 SMB Session Setup AndX 的 Security Blob（未加密时直接可见，SMB 加密时需先解密）。
- 抓包点位于管理端与受害机 445 之间（原文为内网测试环境 192.168.56.x）。

## 检测步骤

1. 在 pcap/Wireshark 中过滤 SMB Session Setup AndX 请求（TCP 445；SMB1 命令 0x73，或 SMB2 SESSION_SETUP），取出 Security Blob 前 8 字节。
2. 按小端解析 d0、d1：`(d0 + d1) & 0xffffffff == 0x3BA6814F` → 命中 DarkPulsar crypto session setup 请求。
3. 对响应方向：若 Security Blob 前两个小端 DWORD 满足 `d0 + d1 == 0xA13C82E` → 命中 DarkPulsar 响应校验。
4. 辅助特征：0xAA64F13D（头字段 `v4 ^ 0xAA64F13D`）可用于样本/内存特征；管理端日志字符串 `Performing crypto session setup`、`CDPClient::PerformSetupSession`、`CDPProtocolHandler::SendRecv` 可作管理模块侧特征。
5. 交叉确认：结合主机侧 IOC——`%SystemRoot%\System32\sipauth32.tsp`（MD5 `96f10cfa6ba24c9ecd08aa6d37993fe4`）、`HKLM\Software\Microsoft\Windows\CurrentVersion\Telephony\Providers` 注册表项、lsass 套接字对与 445 持久连接。

## PoC

```python
# 判定 SMB Session Setup 的 Security Blob 是否为 DarkPulsar crypto session setup（最小示例）
import struct

def is_darkpulsar_setup(blob: bytes) -> bool:
    if len(blob) < 8:
        return False
    d0, d1 = struct.unpack("<II", blob[:8])
    return (d0 + d1) & 0xFFFFFFFF == 0x3BA6814F

# 原文图 3 抓包中的 Security Blob
blob = bytes.fromhex("04d647334bab5e084a7d1d3b728c7d91")
print(is_darkpulsar_setup(blob))   # True: 0x3347d604 + 0x085eab4b = 0x3BA6814F
```

```text
# 原文图 2 反编译要点（管理模块 Darkpulsar-1.1.0）
"[+] - Performing crypto session setup"
*(DWORD*)(pbBuffer + 4) = 0x3BA6814F - *(DWORD*)pbBuffer   # 前两 DWORD 之和 = 0x3BA6814F
v4 = d0 ^ (0x3BA6814F - d0); ... ; field = v4 ^ 0xAA64F13D
# 发送 16 字节后校验响应：
if ( *v25 + v25[1] == 0xA13C82E )   # 响应成功
else TcLog(..., "CDPProtocolHandler::SendRecv Failed (0x%x)", "CDPClient::PerformSetupSession", rc)
```

## 变体与关联

- 关联（同主题卡）：
  - 主机痕迹与行为检测：[[defense-detection-darkpulsar-sipauth32-lsass-socket-445-ioc]]
  - 持久化加载链（TSP/Telephony + AddSecurityPackage → lsass）：[[pentest-persistence-darkpulsar-tspi-telephony-addsecuritypackage-ssp-lsass]]
  - 认证钩子与 DisableSecurity 免密：[[pentest-ad-darkpulsar-spacceptlsamodecontext-hook-auth-bypass]]
- 变体：管理模块可选 SMB/NBT/SSL/RDP 协议与端口，只有 SMB 模式直接以 Session Setup Security Blob 承载该握手；SSL/RDP 模式需在解密后的应用数据中按同样常量（0x3BA6814F / 0xA13C82E / 0xAA64F13D）搜索。
- 同族 DanderSpritz 植入物 `PC_Level3_exe` 走的是另一套 RSA/AES 协议（固定魔术 0x8E3071AB），见 [[defense-forensics-danderspritz-modular-backdoor-rsa-aes-protocol]]，不要与本卡的 DarkPulsar 常量混淆。
- 边界：常量随版本可能变化；SMB 加密会隐藏 Security Blob；本卡依据原文反编译片段与单张成功抓包，未给出完整握手报文格式。

## 检测与防御

- 检测：把 `d0 + d1 == 0x3BA6814F`（请求）/ `== 0xA13C82E`（响应）做成 SMB 解析规则（Suricata/Zeek/NDR），并配合 0xAA64F13D 和 `PerformSetupSession` 字样做样本/内存特征；主机侧配合 sipauth32.tsp 哈希、Telephony\Providers 注册表、TapiSrv 启动类型、lsass 套接字对/445 持久连接等 IOC。
- 防御：禁用或审计 TSP/SSP 扩展点与 telephony 服务，拦截未签名 DLL 作为安全包/电话服务提供程序加载，启用 LSA 保护（RunAsPPL）与安全启动，限制 445 出站并监控；发现后隔离主机、清除 sipauth32.tsp 与注册表项、重置管理员凭据。
