---
id: ctf-forensics-memory-dumpregistry-wrr-host-version-user
title: 内存镜像恢复容器身份三要素：dumpregistry 导出 hive + WRR 读主机名/系统版本 + filescan 取登录用户名
type: scenario
domain: ctf
path: ctf/forensics
technique: memory-dumpregistry-wrr-computername-productversion-filescan-username
tags:
- ctf
- forensics
- memory
- volatility2
- dumpregistry
- registry
- filescan
- windows
cve: []
severity: info
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-17'
verification:
  verified_by: verifier-V881
  verified_at: '2026-11-17T00:35:49+08:00'
  notes: 已对照原文与 27-29 图核对 dumpregistry 导出 SYSTEM/SOFTWARE、WRR 读主机名 DESKTOP-4N21ET2、filescan 取 \Users\Ado；原文正文/最终答案按 6.3.18363 计算、截图实为 6.3.18362，卡片按截图并已注明差异；PoC 未实跑。
url: /docs/ctf/forensics/ctf-forensics-memory-dumpregistry-wrr-host-version-user/
draft: false
kb_aliases:
- 内存镜像容器基本信息
- dumpregistry 导出注册表
- MiTeC WRR 读取主机名
- SOFTWARE 产品版本
- filescan 用户名
---

## 一句话结论

CTF/应急中需要回答「容器基本信息（操作系统版本 + 主机名 + 登录用户名）」时，可用 Volatility2 `dumpregistry` 从内存镜像导出 SYSTEM/SOFTWARE 等注册表 hive，再用 MiTeC Windows Registry Recovery（WRR）等工具直接读出 `Machine name` 与 `Product Version`，同时用 `filescan` 检索 `\Users\<用户名>\` 路径恢复用户目录名，三者拼出完整身份信息。

## 原理

- **注册表 hive 驻留内存**：Windows 把注册表 hive 的页保存在内核分页池中，`dumpregistry` 会按 hive 结构从内存重建出 `SYSTEM.reg`、`SOFTWARE.reg` 等文件，离线即可解析，不依赖磁盘上的注册表文件。
- **主机名位置**：`SYSTEM\ControlSet001\Control\ComputerName\ComputerName` 的 `ComputerName` 值即当前主机名；WRR 的 General/Computer 视图会直接显示 `Machine name`。
- **系统版本位置**：`SOFTWARE\Microsoft\Windows NT\CurrentVersion` 的 `ProductName`/`ProductVersion`/`CurrentBuild` 给出产品名与版本（示例 `Product Version: 6.3.18362`，其中 18362 与内存镜像 `windows.info` 的构建号一致，可交叉验证；原文正文与最终答案按 `6.3.18363` 计算，与截图显示的 `6.3.18362` 相差一位，实际以 hive 读数为准）。
- **用户名来源**：用户登录后，其配置文件目录被大量文件对象引用；`filescan`/`windows.filescan` 输出中会出现 `\Users\<用户名>\Desktop\...`、`\Users\<用户名>\Documents\...` 等路径，取 `\Users\` 后第一段目录名即登录用户名（示例 `Ado`）。
- **为什么三路交叉**：单一来源可能被伪造或缓存覆盖；主机名、产品版本、用户目录分别来自 SYSTEM hive、SOFTWARE hive 和文件对象，互不依赖，组合结果更可靠。

## 触发条件

- 已获得 Windows 内存镜像，Volatility2 能确定可用 profile（或 Volatility3 可解析符号）。
- 需要确认容器的主机名、系统版本、登录用户等基础身份信息（CTF 问答或入侵主机画像）。
- 镜像中注册表 hive 页与用户目录文件对象未被大量覆盖。

## 利用步骤

1. 用 Volatility3 `windows.info` 或 Volatility2 `imageinfo` 确定内核版本与 profile。
2. Vol2 导出注册表：`vol.py -f mem.vmem --profile=<Profile> dumpregistry -D ./out/`，得到 `registry.0x...SYSTEM.reg`、`registry.0x...SOFTWARE.reg` 等。
3. 用 MiTeC WRR（或 Registry Explorer/RegRipper）打开 SYSTEM hive，读取 `Machine name`；打开 SOFTWARE hive，读取 `Product Name` 与 `Product Version`。
4. 运行 `filescan`（Vol2）或 `windows.filescan`（Vol3），过滤 `\Users\` 路径，统计出现的用户目录名，结合 `Desktop`/`Documents`/`Downloads` 子路径确认真实登录用户。
5. 将系统版本号、主机名、用户名按题目要求拼接并做哈希/比对；必要时用 `windows.info` 的构建号交叉验证产品版本、用 `printkey`（Vol2）直接读取 `ComputerName` 复核。
6. 记录命令、profile、hive 文件名与输出，作为证据固化。

## PoC

```bash
# 1) 导出注册表 hive（Vol2）
python2 vol.py -f mem_secret-963a4663.vmem --profile=Win10x64_18362 dumpregistry -D ./

# 2) 用 MiTeC WRR 打开 SYSTEM hive 读取主机名
#    General 视图 -> Machine name: DESKTOP-4N21ET2

# 3) 用 MiTeC WRR 打开 SOFTWARE hive 读取系统版本
#    Windows Installation -> Product Version: 6.3.18362

# 4) 文件对象中检索用户目录（Vol3；Vol2 用 filescan）
python3 vol.py -f mem_secret-963a4663.vmem windows.filescan | grep -ai "\\\\Users\\\\"

# 命中示例：\Users\Ado\Desktop\desktop.ini -> 登录用户名 Ado
```

## 变体与关联

- 变体：Vol2 `printkey -K "ControlSet001\Control\ComputerName\ComputerName"` 或 Vol3 `windows.registry.printkey` 可直接读主机名，不必导出整个 hive；RegRipper 插件可批量导出同类字段。
- 关联：[[defense-forensics-volatility2-cmdline-hashdump-netscan-triage]]（printkey 取主机名、hashdump 取账户哈希的同类内存排查）、[[ctf-forensics-volatility-filescan-wallpaper-atbash-cmdscan]]（filescan 检索文件对象）、[[ctf-forensics-memory-image-flag-keyword-search]]（内存字符串检索基础手法）。
- 边界：注册表 hive 页被覆盖或损坏时 dumpregistry 可能失败，可改用 `printkey`/`hivelist` 直接读键；用户名目录名不一定是登录用户名（可能被重命名），需结合 SAM、UserAssist、环境变量交叉确认。

## 检测与防御

- 取证侧：dumpregistry 生成的 hive 文件含账户与系统配置等敏感信息，应加密保存并记录来源；不同来源字段冲突时以多来源交叉为准。
- 防御侧：内存镜像本身即高价值证据，采集与传输需授权、加密与审计；主机名/用户名的伪装检测应结合注册表、进程与网络多视角。
