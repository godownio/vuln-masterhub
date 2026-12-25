---
id: defense-detection-zerologon-hunt-4742-5805-zeek-netrserver
title: ZeroLogon 威胁狩猎：4742 ANONYMOUS LOGON 改机器账户 + 5805 认证失败风暴 + 5827-5831 补丁事件与 Zeek netlogon 高频检测
type: scenario
domain: defense
path: defense/detection
technique: zerologon-threat-hunting-events-zeek
tags:
- detection
- threat-hunting
- zerologon
- cve-2020-1472
- netlogon
- windows-event-log
- zeek
- dce-rpc
- siem
cve:
- CVE-2020-1472
severity: high
confidence: medium
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V979
  verified_at: '2026-11-20T22:17:43+08:00'
  notes: 已对照原文核对：4742（ANONYMOUS LOGON 更改 DE1AY\DC$，img/10）、5805 NETLOGON 认证失败（img/11，原文 5580 疑为笔误、卡内已标注）、5827-5831 补丁事件清单、Zeek dce_rpc netlogon 高频 NetrServerReqChallenge/NetrServerAuthenticate3 与全零 Client Credential（img/12）均与正文一致；复现部分 07-09 与卡片外 skip 记录一致。与同 CVE 攻击卡 pentest-ad-zerologon-netlogon-aes-cfb8-auth-bypass（cosine 0.9278）为攻防两面，检测信号/环境/规则 PoC 不同，append_scenario 理由成立；dup-scan 无涉及本卡 pair。原文本轮为实验环境（WS2012R2/Ubuntu1604）未标注受影响版本区间，未填 affected_versions。图片抽读 6/12（07/08/09/10/11/12），其余 6 张为原理示意图与环境截图，策略性未读（worker 已读等价内容）。
url: /docs/defense/detection/defense-detection-zerologon-hunt-4742-5805-zeek-netrserver/
draft: false
kb_aliases:
- ZeroLogon 检测
- CVE-2020-1472 威胁狩猎
- 4742 事件 机器账户
- 5805 Netlogon 认证失败
- 5827 5828 5829 5830 5831
- Zeek dce_rpc netlogon
- NetrServerAuthenticate3 全零 credential
---

## 一句话结论

ZeroLogon 的狩猎可建立在三类可观测信号上：域控安全日志 `4742`（主体为 `ANONYMOUS LOGON`、被修改的是 `DC$` 等机器账户）与系统日志 `5805`（Netlogon 会话认证失败）在攻击尝试期间成对/成簇出现；安装 2020-08 补丁后新增 `5827/5828`（拒绝易受攻击的 Netlogon 连接）与 `5829/5830/5831`（允许易受攻击连接）事件可用于发现兼容模式下的脆弱连接；网络侧在 Zeek `dce_rpc` 日志中短时间内出现大量 `NetrServerReqChallenge` / `NetrServerAuthenticate3` 请求（Client Credential 为全 0）是攻击的高置信特征。

## 原理

- **攻击行为链**：Zerologon 利用 Netlogon（MS-NRPC）AES-CFB8 全零 IV 缺陷，以全 0 client challenge 反复尝试 NetrServerAuthenticate3，约 1/256 概率通过认证后调用 NetrServerPasswordSet2 把域控机器账户口令置空；随后用空口令 DCSync 导出域内凭据。
- **为什么产生 4742**：机器账户口令被重置会记录计算机账户更改事件 `4742`，安全日志中主体为 `ANONYMOUS LOGON` / `NT AUTHORITY`，被更改账户为域控机器账户（如 `DE1AY\DC$`）。正常运维/加域也会产生 4742，单看误报高，需要与失败事件关联。
- **为什么产生 5805**：每次 Netlogon 会话认证失败都会在系统日志记录 `5805`（来源 NETLOGON），攻击的数百次尝试会在短时间内形成失败风暴；原文同时提到 `5580` 作为失败尝试事件（疑似笔误，实际环境需以 5805 为准核实）。
- **补丁后的新事件**：2020-08 补丁让 Netlogon 记录脆弱连接：拒绝时产生 `5827`/`5828`，允许（审计/兼容模式）时产生 `5829`/`5830`/`5831`。出现“允许”类事件说明环境仍处于脆弱兼容状态。
- **网络侧特征**：攻击需要对同一域控高频调用 NetrServerReqChallenge/NetrServerAuthenticate3；Wireshark 中 NetrServerAuthenticate3 请求的 `Client Credential` 为 `0000000000000000`、响应大量 `STATUS_ACCESS_DENIED`。按源 IP 在 1 分钟内计数即可区分正常认证。

## 触发条件

- 能采集域控的 Windows 安全日志与系统日志（SIEM/EDR），并保留 NETLOGON 来源事件；或能访问域控全流量/Zeek `dce_rpc` 日志。
- 对正常机器账户改密频率、Netlogon 认证失败基线有了解，便于设置阈值降低误报。
- 补丁状态不同，使用的信号组合不同：未打补丁看 4742+5805；已打补丁看 5827-5831。

## 利用步骤

1. **日志规则（核心）**：在 SIEM 中建立关联规则——同一时间窗内 `EventID=4742` 且 `SubjectUserName="ANONYMOUS LOGON"` 且 `TargetUserName` 为 `*$`（机器账户），与 `EventID=5805`（来源 NETLOGON）失败次数突增同时命中；若有 5580 事件也一并观察。
2. **补丁事件巡检**：检索 `5827`/`5828`（拒绝易受攻击连接）与 `5829`/`5830`/`5831`（允许）事件；出现允许类事件优先排查未启用强制模式的域控/设备。
3. **网络规则**：在 Zeek `dce_rpc` 日志中按 `endpoint=netlogon`、`operation=NetrServerReqChallenge` 或 `NetrServerAuthenticate3` 统计，同一 `src_ip` 1 分钟内请求数超过阈值（示例 >100）即告警；命中后在 pcap 中确认 Client Credential 是否全 0。
4. **闭环处置**：隔离发起主机；检查域控机器账户口令是否被置空、是否出现 DCSync（4662）等后续行为；按恢复流程重置机器账户口令并轮换域管凭据。

## PoC

```yaml
title: Possible CVE-2020-1472 (zerologon)
description: CVE-2020-1472 may create many NetrServerReqChallenge & NetrServerAuthenticate3 requests in a short time.
logsource:
  product: zeek
  service: dce_rpc
detection:
  selection:
    endpoint: 'netlogon'
    operation: 'NetrServerReqChallenge'
  selection2:
    endpoint: 'netlogon'
    operation: 'NetrServerAuthenticate3'
  timeframe: 1m
  condition: selection or selection2 | count() by src_ip > 100
falsepositives:
- unknown
level: high
```

```text
# Windows 事件关联（伪规则）
EventID=4742 AND SubjectUserName="ANONYMOUS LOGON" AND TargetUserName="*$"
  JOIN EventID=5805 (provider NETLOGON) count > N within 1m BY SourceWorkstation
```

说明：阈值与事件字段随 Windows 版本/审计策略不同需调参；补丁事件 5827-5831 的语义以微软公告与本地实测为准。

## 变体与关联

- **攻击侧原理与利用**：[[pentest-ad-zerologon-netlogon-aes-cfb8-auth-bypass]]、[[pentest-ad-zerologon-cve-2020-1472-machine-account-reset-dcsdump-restore]]。
- **流量特征复核**：Wireshark `dcerpc` 过滤 `NetrServerAuthenticate3`，请求 `Client Credential: 0000000000000000` 且响应 `STATUS_ACCESS_DENIED` 大量重复。
- **边界**：域控未开启相应审计/日志未集中会导致 4742/5805 缺失；正常批量加域/机器账户维护会产生 4742，必须关联失败风暴；仅凭 5827-5831 只能说明存在脆弱连接，不等于攻击成功。

## 检测与防御

- **根治**：域控安装 2020-08 及后续累积更新并启用 Zerologon 强制模式（Enforcement Mode），确认所有 DC 均已覆盖；限制 Netlogon RPC 暴露面。
- **监测**：上述 4742/5805 关联、5827-5831 巡检、Zeek/SIEM 高频 NetrServerAuthenticate3 全零 credential 规则；对机器账户口令异常变更、DCSync（4662）与异常 4624 类型 3 登录联动告警。
- **应急**：确认机器账户口令被置空后立即恢复，轮换域管凭据与 krbtgt（两次），排查横向与凭据导出痕迹。
