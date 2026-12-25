---
id: ctf-forensics-volatility2-lsadump-defaultpassword-autologon
title: Volatility2 lsadump 从内存镜像恢复 Winlogon 自动登录明文密码与 LSA secret
type: scenario
domain: ctf
path: ctf/forensics
technique: volatility2-lsadump-defaultpassword-lsa-secrets-memory
tags:
- ctf
- forensics
- memory
- volatility2
- lsadump
- defaultpassword
- autologon
- credential
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-17'
verification:
  verified_by: verifier-V881
  verified_at: '2026-11-17T00:40:59+08:00'
  notes: 已对照原文与 02-04 图核对：imageinfo 多候选取首个 Win7SP1x64、pslist 验证、lsadump 输出 DefaultPassword 的 UTF-16LE 字节与 flag{W31C0M3 T0 THiS 34SY F0R3NSiCX} 一致（原文正文称 dumphash，实际执行 lsadump，卡片按实际命令）；PoC 未复跑。
url: /docs/ctf/forensics/ctf-forensics-volatility2-lsadump-defaultpassword-autologon/
draft: false
kb_aliases:
- lsadump 读 DefaultPassword
- Winlogon 自动登录密码内存取证
- LSA secret 提取
- DPAPI_SYSTEM secret
- Volatility2 凭据插件
---

## 一句话结论

对 Windows 内存镜像运行 Volatility2 的 `lsadump` 插件，可从内存中的注册表 hive 恢复 LSA secrets 与 Winlogon 自动登录配置的 `DefaultPassword` 明文；当目标启用了 AutoAdminLogon 时，无需登录系统、无需磁盘镜像，即可直接读到账户明文口令（本例输出 `flag{W31C0M3 T0 THiS 34SY F0R3NSiCX}`）。

## 原理

- **AutoLogon 的明文口令**：Windows 配置自动登录时，会在 `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` 写入 `AutoAdminLogon=1`、`DefaultUserName`、`DefaultDomainName`、`DefaultPassword`。`DefaultPassword` 是明文（仅部分版本改用 LSA secret 存储），随注册表 hive 一起驻留内存。
- **LSA secrets 在内存中**：SECURITY hive 中的 LSA secrets（如 `DPAPI_SYSTEM`、服务账户口令、自动登录凭据）在系统运行期间可被解析；`lsadump` 插件定位内存中的 hive 结构并按 secret 结构输出名称与数据。
- **插件行为**：Vol2 `lsadump` 的输出除 LSA secrets 外，还会以 `DefaultPassword` 字段给出 Winlogon 自动登录口令；值为 UTF-16LE 字符串，直接按输出读取即可，注意保留其中的空格（本题提示中有空格，不能去掉）。
- **与磁盘取证的区别**：磁盘上的 SECURITY/SAM hive 常被系统锁定或需 SYSTEM 权限，而内存镜像里 hive 页已解密驻留，离线即可解析；内存镜像还可能保留已删除/已轮换的旧 secret。
- **profile 确认**：`imageinfo` 可能一次给出多个候选（如 Win7SP1x64、Win7SP0x64、Win2008R2SP0x64 等），先选首个候选并用 `pslist` 验证输出合理后再继续。

## 触发条件

- 已获得 Windows 内存镜像（vmem/raw/dmp），Volatility2 能找到可用 profile（或先用 Vol3 确认版本）。
- 目标系统配置过自动登录（`AutoAdminLogon=1` 且 `DefaultPassword` 未被清理），或 LSA secrets 仍驻留内存。
- 授权取证或 CTF 环境。

## 利用步骤

1. `volatility -f Target.vmem imageinfo`，从 `Suggested Profile(s)` 中选第一个（如 `Win7SP1x64`）。
2. 用 `pslist` 验证 profile：能正常列出 System、smss.exe 等进程即确认。
3. 运行 `volatility -f Target.vmem --profile=Win7SP1x64 lsadump`，读取输出中的 `DefaultPassword` 字段（UTF-16 字符串）与 `DPAPI_SYSTEM` 等 LSA secrets。
4. 按题目/取证要求处理口令（如保留空格、拼接哈希）；与 `printkey` 读 Winlogon 键、`hashdump` 取 NTLM 等交叉验证。
5. 记录命令、profile、插件版本与原始输出，作为证据固化。

## PoC

```bash
# 1) 识别 profile（取首个建议）
volatility_2.6_win64_standalone.exe -f Target.vmem imageinfo

# 2) 验证 profile
volatility_2.6_win64_standalone.exe -f Target.vmem --profile=Win7SP1x64 pslist

# 3) 读取 DefaultPassword 与 LSA secrets
volatility_2.6_win64_standalone.exe -f Target.vmem --profile=Win7SP1x64 lsadump
```

输出示例（节选）：

```text
DefaultPassword
0x00000000  48 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  H...............
0x00000010  66 00 6c 00 61 00 67 00 7b 00 57 00 33 00 31 00  f.l.a.g.{.W.3.1.
...
（UTF-16LE 解码后为 f l a g { W 3 1 C 0 M 3   T 0   T H i S   3 4 S Y   F 0 R 3 N S i C X }）
```

## 变体与关联

- 变体：不同 Windows 版本把自动登录口令放到 LSA secret（如 `DefaultPassword` secret）而非注册表值时，用 `mimikatz` 的 `lsadump::secrets` 或 Vol2 `mimikatz`/`cachedump` 补充；也可用 `printkey -K "Winlogon"` 直接读注册表键。
- 关联：[[defense-forensics-volatility2-mimikatz-wdigest-credential]]（Vol2 mimikatz 插件取 wdigest 明文）、[[defense-forensics-volatility2-cmdline-hashdump-netscan-triage]]（hashdump/printkey 综合取凭据）、[[pentest-privilege-escalation-windows-autologon-registry-credential]]（在线主机读 DefaultPassword 的手法）。
- 边界：自动登录禁用或 `DefaultPassword` 已被组策略清理时无输出；profile 选错会导致 hive 解析失败或输出乱码；Windows 10/11 默认用 LSA secret 保护，需换插件或结合 mimikatz。

## 检测与防御

- 取证侧：内存镜像含明文凭据，按敏感证据加密留存；记录 profile 与插件版本，避免误读 wide-char 字符串。
- 防御侧：生产机禁用 AutoAdminLogon；必须使用时改用 LSA secret 或凭据管理器，配置后清理 `DefaultPassword`；限制内存转储权限并审计转储行为。
- 检测：审计 Winlogon 键中是否存在 `DefaultPassword`/`AutoAdminLogon=1`；监控大规模内存转储与 Volatility 类工具在取证机上的执行（授权场景除外）。
