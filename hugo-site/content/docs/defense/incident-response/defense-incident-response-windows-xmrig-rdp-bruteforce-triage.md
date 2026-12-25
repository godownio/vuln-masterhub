---
id: defense-incident-response-windows-xmrig-rdp-bruteforce-triage
title: Windows 挖矿应急：Security 4625 定位 RDP 爆破时间与源 IP，任务管理器顺进程路径发现 xmrig 目录，借 Autoruns 找 systems.bat 守护脚本并读 config.json 提取矿池与钱包
type: scenario
domain: defense
path: defense/incident-response
technique: windows-xmrig-rdp-bruteforce-triage-config-watchdog
tags:
- windows
- incident-response
- miner
- xmrig
- rdp
- bruteforce
- persistence
- config
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1096
  verified_at: '2026-12-12T23:12:51+08:00'
  notes: 已通读全文并逐张核对图52-58：4625最早一批2024/5/21 20:25:22与源192.168.115.131/administrator、任务管理器93%内存与c3pool目录内xmrig.exe/config.json/config_background.json/miner.bat/nssm.exe/WinRing0x64.sys/xmrig.log、火绒剑启动项systems及路径C:\Users\Administrator\AppData\systems.bat、脚本PowerShell DownloadFile setup_c3pool_miner.bat后以& $tempfile 钱包地址调用、config.json pools url auto.c3pool.org:80与钱包/worker均一致。已修正两处：system.bat→systems.bat；删除图中不可见的Start-Process与-Pool auto.c3pool.org:443表述，改为按图记录& $tempfile调用。另抽读27/45/49/51确认其余靶场场景均属已覆盖或靶场流程。dedup仅自身重复，其余miner相关卡非同链。未设affected_versions（原文未给组件受影响版本）。未复跑。
url: /docs/defense/incident-response/defense-incident-response-windows-xmrig-rdp-bruteforce-triage/
draft: false
kb_aliases:
- Windows 挖矿应急
- xmrig 挖矿病毒排查
- 4625 爆破定位
- c3pool 矿工
- systems.bat 守护脚本
- config.json 矿池提取
- Autoruns 找启动脚本
---

## 一句话结论

Windows 主机出现 CPU/内存异常时，按“Security 日志 4625 失败登录 → 最早时间与源 IP/工作站名（本例 2024/5/21 20:25:22、192.168.115.131、administrator，指向 3389 RDP 爆破）→ 任务管理器高占用进程的路径 → 用户目录下的 c3pool/xmrig 目录（xmrig.exe、config.json、miner.bat、nssm.exe、WinRing0x64.sys、xmrig.log）→ 结束进程观察是否自动重启 → Autoruns/火绒剑定位 systems.bat 守护脚本 → 读 config.json 的 pools[].url/user 取矿池与钱包”这条链，可以在不依赖流量日志的情况下还原挖矿入侵的入口、驻留与收益地址。

## 原理

- **爆破痕迹在 4625**：RDP 暴露 3389 且口令较弱时，攻击者用字典连续登录失败，Security 日志产生大量事件 4625（登录失败），详情含目标账户、源网络地址、工作站名、失败原因与登录进程（NTLM）。最早一批 4625 的时间就是攻击开始时间，重复出现的源地址就是攻击 IP。
- **挖矿目录特征**：xmrig 部署目录通常同时出现 `xmrig.exe`、`config.json`/`config_background.json`、`miner.bat`、`xmrig.log`，还可能带 `nssm.exe`（把矿工注册为 Windows 服务）与 `WinRing0x64.sys`（矿工读取硬件/温度用的驱动），目录名常直接用矿池名（本例 `c3pool`）。
- **config.json 是收益线索**：`pools[]` 中 `url` 为矿池地址（本例 `auto.c3pool.org:80`）、`user` 为钱包地址/worker（本例 `4APXVhukGNiR5kqqVC7jwiVaa5jDxUgPohEtAyuRS1uyeL6K1LkkBy9SKx5W1M7gYyNneusud6A8hKjJCtVbeoFARuQTu4Y`）、`pass` 为 worker 名；`keepalive`/`tls` 等字段可辅助识别。
- **守护脚本解释“杀不掉”**：直接结束 xmrig 后进程又出现，说明有脚本/服务/计划任务在拉起。用 Autoruns/火绒剑查看启动项可发现 `systems.bat` 一类脚本；本例脚本（`C:\Users\Administrator\AppData\systems.bat`）用 PowerShell `System.Net.WebClient.DownloadFile` 下载 `https://download.c3pool.org/xmrig_setup/raw/master/setup_c3pool_miner.bat` 到临时文件，再以 `& $tempfile <钱包地址>` 调用该安装脚本（截图中钱包地址后的参数被截断），既完成重装又隐藏真实落地位置。
- **入口与端口**：题目未给流量，但 4625 的源地址与账户、3389 服务的暴露、以及后续矿工目录共同指向“RDP 爆破进入后投递矿工”；若边界有 NAT/SNAT，4625 里的源地址可能是网关地址（见关联卡）。

## 触发条件

- 目标为 Windows 主机，Security 审计开启（4624/4625 有记录），系统盘/用户目录可读。
- 攻击者通过 RDP 弱口令爆破获得登录，随后投放 xmrig 类矿工并做持久化/守护。
- 主机尚在线或磁盘镜像可分析；日志未被清空。
- 需要回答“何时被入侵、从哪来、矿池与钱包是什么、如何驻留”。

## 利用步骤

1. 事件查看器/`Get-WinEvent` 过滤 Security 4625，按时间排序找最早一批失败登录；记录时间、目标账户、`源网络地址`、`工作站名`、失败原因（本例 2024/5/21 20:25:22 起，源 192.168.115.131，账户 administrator）。
2. 确认 3389 是否对外（`netstat -ano | findstr :3389`、防火墙/端口映射），结合 4625 判定 RDP 爆破入口。
3. 打开任务管理器/资源监视器，按 CPU/内存排序看异常进程（本例内存 93%）；右键“打开文件所在位置”顺路径发现矿工目录。
4. 列出目录内容：`xmrig.exe`、`config.json`、`config_background.json`、`miner.bat`、`xmrig.log`、`nssm.exe`、`WinRing0x64.sys` 等；记录修改时间（本例 config.json 2024/12/25、miner.bat 2024/5/21）。
5. 读 `config.json` 的 `pools[].url`/`user`/`pass`，得到矿池域名与钱包地址；读 `xmrig.log` 确认实际连接的矿池与启动参数。
6. 结束矿工进程，观察是否自动重启；若重启，用 Autoruns/火绒剑检查启动项、服务、计划任务，定位守护脚本（本例 `systems.bat`），读取脚本中的下载 URL、钱包与启动参数。
7. 清理顺序：先停守护（服务/计划任务/脚本）再删矿工目录与驱动；修改账户口令、关闭 3389 公网暴露或加白名单/双因素；全盘查杀并复核 4625 是否仍在增长。

## PoC

```powershell
# 1) 4625 失败登录时间线（最早时间、源 IP、账户）
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} |
  Select-Object TimeCreated, @{n='User';e={$_.Properties[5].Value}},
                @{n='SrcIP';e={$_.Properties[19].Value}} |
  Sort-Object TimeCreated

# 2) 找矿工目录/进程
Get-Process | Sort-Object CPU -Descending | Select-Object -First 10 Name,Id,Path
# 或按目录特征搜索
Get-ChildItem C:\Users -Recurse -Include config.json,xmrig.exe,miner.bat -ErrorAction SilentlyContinue

# 3) 读取矿池与钱包
Get-Content .\config.json | Select-String -Pattern 'url|user|pass'
```

```text
# config.json 关键字段示例
"pools": [ { "url": "auto.c3pool.org:80",
             "user": "4APXVhukGNiR5kqqVC7jwiVaa5jDxUgPohEtAyuRS1uyeL6K1LkkBy9SKx5W1M7gYyNneusud6A8hKjJCtVbeoFARuQTu4Y",
             "pass": "WIN-E2Q5H2DPBGH", "keepalive": true, "tls": false } ]
```

## 变体与关联

- **矿池/钱包归因**：拿到 `user` 后可到矿池面板查 worker/支付记录并上链核对，见 [[defense-forensics-xmrig-monero-payment-id-pool-tracking]]；本卡覆盖的是从主机侧到 config 的取证路径。
- **登录日志方法**：4624/4625 的字段与来源 IP 提取见 [[defense-incident-response-logparser-security-evtx-logon-traceback]]；仅命令行环境下的日志/进程/服务排查见 [[defense-incident-response-windows-cli-only-triage-command-matrix]]。
- **入口隐藏**：若主机位于 NAT 之后且边界做了 SNAT，4625 中的源地址可能是网关，需要结合边界设备日志，见 [[defense-forensics-rdp-source-gateway-snat]]。
- **Linux 挖矿变体**：见 [[defense-incident-response-linux-miner-dotidea-lolminer-mine-doge-pool-wallet]]、[[defense-incident-response-teamtnt-cloud-miner-docker-2375-ttps]]。
- **边界**：日志被清空、矿工无 config（纯命令行参数）或守护在内存中时，需要结合进程命令行、网络连接与镜像取证补充。

## 检测与防御

- **检测**：短时间内大量 4625 后紧跟 4624（登录成功）；新建的矿工目录/进程名与 `c3pool`/`xmrig` 字符串；`nssm.exe`/`WinRing0x64.sys` 落地；启动项中出现 AppData 下的 `.bat`/PowerShell 下载执行；出站连接矿池域名/端口。
- **防御**：3389 不对公网开放，必须开放时限制源 IP、启用账户锁定与双因素、禁用 administrator 远程登录并改强口令；对用户目录/临时目录新增可执行与脚本做告警；矿池域名与外联做 DNS/流量阻断；定期备份并保留 Security 日志。
