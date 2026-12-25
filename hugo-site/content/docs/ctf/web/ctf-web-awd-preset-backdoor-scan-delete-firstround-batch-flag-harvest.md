---
id: ctf-web-awd-preset-backdoor-scan-delete-firstround-batch-flag-harvest
title: AWD 预置后门首轮抢分：下载 web 目录用 webshell 查杀工具找出并删除本队预留一句话，同时用赛前准备好的脚本按同路径同口令遍历全场批量收首轮 flag（记 firstround_flag.txt）
type: scenario
domain: ctf
path: ctf/web
technique: awd-preset-backdoor-scan-delete-firstround-batch-flag-harvest
tags:
- ctf
- awd
- webshell
- preset-backdoor
- first-round
- batch
- flag
- php
cve: []
severity: medium
confidence: low
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1503
  verified_at: '2026-12-22T03:27:07+08:00'
  notes: 已对照原文核对：预留后门一节为将 web 目录下载到本地用 webshell 查杀工具扫描定位预留后门、发现后立即删除，并用赛前准备好的脚本配置其他队伍地址、shell 路径和密码批量发起第一波攻击、flag 记录在 firstround_flag.txt；卡片机制与步骤与原文一致，PoC 已标注非原文代码（原文配图未落盘，confidence low 恰当）；无比赛名/题目名/工具名入卡；dedup 仅本卡与同前提不同目标的一张相关卡，非重复链，保留。
url: /docs/ctf/web/ctf-web-awd-preset-backdoor-scan-delete-firstround-batch-flag-harvest/
draft: false
kb_aliases:
- AWD 预留后门送分题
- 预留后门 首轮抢分
- firstround_flag.txt
- AWD 预置一句话后门 批量
- webshell 查杀工具扫描预留后门
- 预留后门 批量脚本 抢 flag
---

## 一句话结论

AWD 攻防赛各队靶机同构，开赛前常有主办方「预留」的一句话后门（路径与口令全场相同，属送分题）：开赛第一时间把本队 web 目录下载到本地，用 webshell 查杀工具（原文用某 webshell 查杀工具）扫出预留后门并立即删除，同时用赛前写好的批量脚本按同一路径、同一口令遍历其他队伍 IP 直连后门执行命令收 flag，结果记进 firstround_flag.txt——拼的是手速，手工 webshell 工具连接太慢，必须提前备好脚本。

## 原理

- **预留后门来自同构镜像**：AWD 各队服务器由同一镜像下发，主办方为「送分」预埋的一句话木马在所有队伍上的 URL 路径与连接口令相同。因此攻击者一旦在本队找到它，就等于拿到全场通用的入口。
- **本地发现**：把服务器 web 目录（如 `/var/www/html`）下载到本地（原文用 scp 或 WinSCP、FileZilla 等图形工具），用 webshell 查杀工具扫描特征，一般就能定位预留后门文件。
- **先删除再用**：发现后先删除本队服务器上的后门文件，避免自己成为被「送分」的对象；同时用这个后门对别队发起第一波攻击。
- **为什么必须脚本**：原文说用 webshell 管理工具手工连「还没连完，人家估计都删的差不多了」，后门是公开的、对手也会同时清理/抢用，所以赛前就要准备好批量脚本——把其他队伍地址列表、shell 路径和密码填好，开赛即跑；脚本把打到的 flag 记录在 `firstround_flag.txt`。
- **可长期利用**：原文提到可「视情况搅屎」，利用该后门一直维持权限、每轮都得分。
- **对手 IP 来源**：比赛可能给 IP 也可能不给，一般同 C 段/B 段，可用 `nmap -sn 192.168.71.0/24` 或 httpscan 一类脚本先扫出同段存活 host。

## 触发条件

- AWD 线下赛，各队 Web 靶机同构，存在主办方预留的一句话后门（各队路径、口令一致）。
- 攻击者已通过本地扫描知道（或原文所说的「配置」已知的）后门路径与口令。
- 各队靶机间网络可达（同 C/B 段），可从攻击机批量访问其 HTTP 端口。
- 能取得本队 web 目录做本地扫描（ssh/scp 或图形化传输工具）。

## 利用步骤

1. 开赛第一时间把本队 web 目录（/var/www/html）下载到本地备份（scp、WinSCP/FileZilla 等）。
2. 本地用 webshell 查杀工具扫描下载目录，定位预留后门文件并确认其 URL 路径与连接口令。
3. 立即删除本队服务器上的该后门（若镜像里预留多个后门，都要清）。
4. 运行赛前准备好的批量脚本：输入同段其他队伍 IP 列表、shell 路径和密码，遍历各主机请求预留后门执行命令读 flag（如 `cat /flag` 或 flag 接口），把到手的 flag 记录到 `firstround_flag.txt`。
5. 分批提交 flag 拿分；有余力可按原文「搅屎」思路用该后门维持权限，每轮继续得分。
6. 对手 IP 获取：`nmap -sn <网段>/24`（或 httpscan 脚本）扫同段存活主机后再喂给批量脚本。

## PoC

原文未给出批量脚本源码（原文配图为脚本配置与 `firstround_flag.txt` 输出截图，未随文提供），只说明「配置其他队伍地址、shell 路径和密码就可以进行攻击，flag 记录在 firstround_flag.txt 中」。最小骨架（非原文代码）：

```python
# 遍历同段对手 IP，对全场相同的预置一句话后门 POST 口令与命令，记录首轮 flag
import requests

IP_PREFIX = "192.168.71."
SHELL_PATH = "<预置后门路径>"     # 各队相同
SHELL_PASS = "<预置后门口令>"     # 各队相同

out = open("firstround_flag.txt", "a")
for i in range(2, 255):
    try:
        r = requests.post(f"http://{IP_PREFIX}{i}{SHELL_PATH}",
                          data={SHELL_PASS: "cat /flag"}, timeout=1)
        if r.status_code == 200:
            out.write(f"{IP_PREFIX}{i} {r.text.strip()}\n")
    except Exception:
        pass
out.close()
```

```bash
# 同段对手发现（原文提到）
nmap -sn 192.168.71.0/24
```

## 变体与关联

- **关联（同一类预置后门、不同目标）**：`ctf-web-awd-preset-backdoor-batch-plant-nodie-ip-sweep`——同样利用「主办方预置后门路径+口令全场相同」，但载荷是 `file_put_contents` 批量投递不死马 no_die.php 写 `.config.php`；本卡是「本地扫描发现并清除本队后门 + 首轮直连批量收 flag」。
- **关联**：`ctf-web-awd-harvest-reuse-opponent-webshell`（从访问日志收割对手不死马再批量复用）、`ctf-web-awd-ssh-default-cred-batch-chpass-session-keep`（同构靶机默认 SSH 口令批量改密）。
- **关联**：`pentest-persistence-php-self-deleting-loop-webshell`（镜头里的「不死马」机制：自删 + 循环重建）、`pentest-c2-linux-reverse-shell-oneliner-interpreter-selection`（文中「反弹 shell」一节的通用写法）。
- **变体**：「搅屎」——用预留后门维持权限每轮得分；若比赛不允许改后台口令（原文称部分比赛改后台口令视为服务宕机），改口令类操作要慎用。
- **同文其他套路**（备份 web 目录、SSH/后台默认口令改密、不死马、反弹 shell、单文件 WAF、文件监控脚本、自动提交 flag、流量日志分析）在既有卡已有覆盖，不另建卡。

## 检测与防御

- 赛前/主办方：不要在所有靶机预置同一路径同一口令的后门；必须预置时也应随机化路径与口令。
- 本队视角：开赛即备份并扫描自己的 web 目录，发现预留后门先删；关闭后台默认口令、改掉全场相同 SSH 口令。
- 检测：访问日志里同段多个 IP 对同一路径的批量 POST/GET；`nmap -sn` 式 ICMP 扫描；web 目录出现一句话等预留 webshell（webshell 查杀工具/文件完整性监控）。
- 处置：删除后门文件、加文件监控（如既有 AWD 目录完整性监控卡）自动隔离新增文件；比赛规则允许时及时上报。
