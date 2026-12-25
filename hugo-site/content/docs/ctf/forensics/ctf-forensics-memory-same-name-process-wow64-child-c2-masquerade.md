---
id: ctf-forensics-memory-same-name-process-wow64-child-c2-masquerade
title: 内存镜像识别同名伪装木马：pstree 子进程树/创建时间差异 + netscan 回连端口 + 样本 dump 动态验证
type: scenario
domain: ctf
path: ctf/forensics
technique: memory-pstree-same-name-process-child-tree-c2-masquerade
tags:
- ctf
- forensics
- memory
- volatility3
- pstree
- netscan
- process-masquerade
- wow64
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-17'
verification:
  verified_by: verifier-V881
  verified_at: '2026-11-17T00:35:47+08:00'
  notes: 已对照原文与 35/36 图核对 pstree 同名 steam.exe（PID 5004，Wow64 True，无 steamwebhelper 子进程、PPID explorer）、netscan/192.168.241.153:53794->192.168.241.147:8808 CLOSED 无进程归属及导出样本动态回连验证；PoC 未实跑。
url: /docs/ctf/forensics/ctf-forensics-memory-same-name-process-wow64-child-c2-masquerade/
draft: false
kb_aliases:
- steam.exe 同名木马
- pstree 同名进程辨识
- netscan 回连 IP 端口
- 进程导出杀毒验证
- 伪装进程内存取证
---

## 一句话结论

内存镜像中攻击者常把木马命名为正常程序（如 `steam.exe`），可从 `pstree` 里同名进程的**子进程树、父进程、创建时间**差异区分真伪（正版 Steam 会拉起 `steamwebhelper` 子进程，伪冒样本通常孤身一个），再用 `netscan` 的回连 IP/端口与导出样本的动态测试互证，即可定位伪装木马及其 C2。

## 原理

- **进程名可以伪装，内核关系不能**：映像名只是 EPROCESS 中的字符串，攻击者可以随意重命名；但 `PPID`、子进程链、创建时间、会话、句柄数来自内核对象与父进程创建过程，改一个可执行文件名不会复制这些关系。
- **正常客户端有特征子进程树**：Steam 主进程会派生若干 `steamwebhelper` 子进程；若某个 `steam.exe` 没有任何子进程、由 `explorer.exe` 直接拉起、创建时间明显晚于正常实例，就高度可疑。
- **Wow64 只是弱信号**：`Wow64=True` 只说明该进程是 64 位系统上的 32 位进程；正版 Steam 本身也是 32 位，同样显示 True。因此不能单凭 Wow64 判定，必须结合子进程树/时间/网络。
- **netscan 的归属限制**：`netscan` 能列出连接与 PID，但连接关闭后（`CLOSED`）套接字与进程的关联可能已丢失，行里进程名为空；此时 C2 的 IP/端口仍是强指标，需要与导出样本的行为（动态测试回连）和时间线互证。
- **样本动态验证**：把可疑进程内存/可执行文件导出后，在隔离环境运行并抓包，确认回连地址与 netscan 中的记录一致，再用杀毒引擎/沙箱扫描，可补齐静态信息不足的证据链。

## 触发条件

- 已获得 Windows 内存镜像，Volatility2/3 可解析（本例为 Windows 10 18362）。
- 镜像中同时存在多个同名进程，或某进程名与系统/常见软件相同但行为异常。
- 有隔离环境可对导出样本做动态测试（CTF/授权取证）。

## 利用步骤

1. 运行 `windows.pstree`（Vol3）或 `pstree`（Vol2），按进程名统计重复项，重点看父子关系、创建时间、Wow64、句柄数。
2. 对每个同名候选比较：父进程是否为 `explorer.exe`、是否有该软件应有的子进程（如 `steamwebhelper`）、创建时间是否晚于正常实例、SessionId 是否一致。
3. 运行 `windows.netscan`/`netscan`，筛选外部 IP/非标准端口，记录 `CLOSED`/`ESTABLISHED` 行与对应 PID；即使进程名为空，也保留 IP/端口/本地端口/时间。
4. 导出可疑进程：Vol3 `windows.memmap --pid <PID> --dump`（内存）或 `windows.dumpfiles --pid <PID>`（映像），Vol2 可用 `procdump -p <PID> -D <outdir>`；对导出的 PE 做静态字符串/签名检查与杀毒扫描。
5. 在隔离环境动态运行导出样本并抓包，确认回连 IP/端口与 netscan 记录一致；本例为 `192.168.241.147:8808`。
6. 汇总时间线：进程创建时间、连接时间、UserAssist/Prefetch 等痕迹，形成「伪装进程 → C2 连接 → 样本行为」的完整证据链。

## PoC

```bash
# 1) 进程树（Vol3）；也可用 Vol2 pstree
python3 vol.py -f mem_secret-963a4663.vmem windows.pstree | grep -iE "steam|PPID|ImageFileName"

# 2) 网络连接（Vol3）；关注外部 IP/端口与进程归属
python3 vol.py -f mem_secret-963a4663.vmem windows.netscan | grep -i "192.168.241.147\|8808"

# 3) 导出可疑进程内存/映像
python3 vol.py -f mem_secret-963a4663.vmem windows.memmap --pid 5004 --dump
python3 vol.py -f mem_secret-963a4663.vmem windows.dumpfiles --pid 5004
```

输出要点（示例）：`steam.exe` 出现多个实例，其中一个没有 `steamwebhelper` 子进程且创建时间更晚；`netscan` 存在 `192.168.241.153:53794 -> 192.168.241.147:8808 CLOSED` 与 `192.168.241.153:53799 -> 192.168.241.147:8808 CLOSED` 两条记录，进程列为空；导出样本动态测试回连同一 `192.168.241.147:8808`。

## 变体与关联

- 变体：伪装 `svchost.exe` 时用 `cmdline` 看路径/`-k` 参数（见 [[defense-forensics-volatility2-cmdline-hashdump-netscan-triage]]）；注入型木马无独立进程，用 `malfind` 找注入段（见 [[defense-forensics-memory-netscan-malfind-dump-injected-process]]）；被 DKOM 隐藏的进程用 `pslist`/`psscan` 差集（见 [[defense-forensics-pslist-psscan-hidden-terminated-process-diff]]）。
- 关联：[[ctf-forensics-pcap-frontend-aes-login-password-and-memory-anomalous-process-trace]]（netscan 与文件路径基线交叉定位可疑外联进程）、[[ctf-forensics-volatility-windows-plugin-explorer-memdump-foremost]]（进程内存 dump 的后续取证）。
- 边界：连接全为短连接且已关闭时 netscan 可能只剩空进程归属；攻击者也可设置进程名为系统不存在的名字或伪造子进程，需要结合签名、路径、加载模块与时间线综合判断。

## 检测与防御

- 检测：EDR 监控同名进程多实例、异常父进程与缺失特征子进程；核对 PE 数字签名与路径；对可疑进程的创建、网络连接、模块加载做关联告警。
- 防御：应用程序白名单/签名校验；限制用户目录下可执行文件启动；出站流量按域名/IP 白名单管控，阻断未知 C2；定期采集内存与进程快照以便事后取证。
