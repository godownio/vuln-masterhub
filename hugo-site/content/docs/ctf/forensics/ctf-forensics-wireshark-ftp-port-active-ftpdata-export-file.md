---
id: ctf-forensics-wireshark-ftp-port-active-ftpdata-export-file
title: Wireshark FTP 流量取证：控制通道(FTP/21)与数据通道(FTP-DATA)分离，PORT 主动模式下服务端从 20 端口回连客户端数据端口，RETR/LIST 走 FTP-DATA，在 FTP-DATA 包导出分组字节流还原传输文件
type: scenario
domain: ctf
path: ctf/forensics
technique: wireshark-ftp-active-mode-ftpdata-export-file
tags:
- ctf
- forensics
- pcap
- wireshark
- ftp
- ftp-data
- traffic-analysis
- file-carving
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1482
  verified_at: '2026-12-21T17:18:51+08:00'
  notes: 已对照原文与 5 张图片核对：FTP/FTP-DATA 双通道、220 banner（Pure-FTPd）、USER/PASS/331/230/SYST/215、PORT 主动模式服务端从 20 端口回连客户端端口、LIST/RETR 走 FTP-DATA、在 FTP-DATA 包导出分组字节流、QUIT 后 221 带上下行字节数，均与原文及截图一致；关键帧（Frame 4 21→59470、Frame 6 USER、Frame 8 331、Frame 10 PASS、Frame 14/16 SYST/215、Frame 26 FTP-DATA 源端口 20→54529、Frame 70 221）与截图一致；卡内指出原文正文端口 49626、文末答案 49623 与截图端口（59470/54529）互不一致并建议以实际抓包为准，属忠实标注；PoC 的 Frame 12 行已修正为「截图列宽截断 + 完整为 Pure-FTPd 230 OK. Current restricted directory is /」以不超出截图可见内容；flag 具体值未入卡、无题目/赛事名，属可复用的通用 Wireshark FTP 取证手法。dedup 复核：抽取时报告 new（related 0）；V1482 重跑 dedup 出现 likely_duplicate ctf-forensics-wireshark-ftp-brute-230-stream-pass-count（cos 0.9345），读其结论为 FTP 爆破流量分析（ftp.response.code==230 过滤 + 追踪 TCP 流读 USER/PASS + 统计 PASS 次数），与本卡「FTP-DATA 数据通道导出传输文件 + PORT 主动模式识别客户端数据端口」不是同一条链（不同题型、不同操作、不同答案），二者互补且已互链，保留；dup-scan.json 无本卡 pair。domain 与 path 首段一致（ctf），cve 为 []，无 sources 字段；原文无受影响版本，affected_versions 留空正确。未验证点：手头无 ftp.pcapng 未重新在 Wireshark 中打开验证导出步骤。
url: /docs/ctf/forensics/ctf-forensics-wireshark-ftp-port-active-ftpdata-export-file/
draft: false
kb_aliases:
- FTP-DATA 导出文件
- Wireshark 导出 FTP 传输文件
- FTP PORT 主动模式 数据端口
- FTP 流量分析 端口 文件名
- 导出分组字节流 www.tgz
- FTP 双通道 控制 数据
---

## 一句话结论

用 Wireshark 分析 FTP 抓包：FTP 的控制命令走 TCP 21（解析为 FTP），目录列表与文件内容走另一条独立 TCP 连接（解析为 FTP-DATA）；按 220 banner → USER → 331 → PASS → 230 还原登录、看 PORT 命令即知是主动模式（客户端给端口、服务端从数据端口回连）；找到 `RETR <文件名>` 后，在对应的 FTP-DATA 包上右键「导出分组字节流」即可还原被传输的文件，客户端本地接收端口就是该数据连接在客户端一侧的端口。

## 原理

- FTP 使用两条 TCP 连接：控制连接（默认 21，明文传输 USER/PASS/SYST/PORT/CWD/LIST/RETR/QUIT 等命令与 220/331/230/215/226/221 等响应码）与数据连接（只承载目录列表或文件内容，Wireshark 解析为 FTP-DATA）。
- 登录过程：服务端建连后主动发 220 banner（原文 Pure-FTPd，含服务器程序、当前时间、端口、不允许匿名登录、不活动断开时限）→ 客户端 `USER ftp` → `331 User ftp OK. Password required`（原文注释：不论用户是否存在都会要求密码）→ `PASS ftproot` → `230 OK. Current restricted directory is /`。原文截图还可见客户端主动发 `SYST` → `215 UNIX Type: L8`。
- 主动模式（PORT）：客户端发送 `PORT` 命令声明自己监听的地址和端口（六个数字 h1,h2,h3,h4,p1,p2，端口 = p1×256+p2），服务端随后主动回连该端口，后续数据都走这条新 TCP 连接。原文总结：客户端连服务端 21 端口传命令，服务端连客户端端口传数据，可用 FTP 与 FTP-DATA 包的端口号判断（截图里 FTP-DATA 帧源端口 20、目的端口即客户端端口）。
- `LIST`（列目录）与 `RETR`（取文件，原文 `RETR www.tgz`）都会新建数据连接；文件内容只出现在 FTP-DATA 包里，因此要提取文件就在 FTP-DATA 包上操作。
- 传输结束：原文中服务端在目录数据传输完后主动发 `226` 表示关闭数据传输；`QUIT` → `221 Goodbye`，响应里还带本次上传/下载字节数（原文 `uploaded 0 and downloaded 1 kbytes`）。
- 「客户端本地接收端口」是数据连接在客户端一侧的端口（主动模式下为 FTP-DATA 包的目的端口 / PORT 命令声明的端口），不是控制连接的 21，也不是控制连接的客户端源端口。

## 触发条件

- 有包含 FTP 会话的 pcap/pcapng，且 FTP 为明文（非 FTPS/SFTP）；Wireshark 能默认把控制/数据包分别解析为 FTP 与 FTP-DATA。
- 抓包包含数据连接（LIST/RETR 触发的独立 TCP 连接）。
- 题面要求找「传输的文件」「本地端口」「文件名」等（原文 flag 格式为 `本地端口号_传输文件名`）。

## 利用步骤

1. 打开抓包文件，看协议列：FTP 为控制命令/响应，FTP-DATA 为数据；先整体浏览会话顺序。
2. 读控制通道：220 banner → `USER ftp` → 331 → `PASS ftproot` → 230 登录成功；`SYST` → `215 UNIX Type: L8`。
3. 找 `PORT` 命令（主动模式）：客户端指定端口后服务端回连，之后目录与文件数据都走新建的 TCP 数据连接。
4. 找 `CWD default`、`LIST`、`RETR www.tgz`：`RETR` 的参数就是被下载的文件名。
5. 定位紧随其后的 FTP-DATA 包，展开 `FTP Data` 字段，右键「导出分组字节流（Export Packet Bytes）」保存为对应文件名（如 www.tgz）。
6. 若要客户端本地端口，看该 FTP-DATA 包的 TCP 目的端口（主动模式是服务端→客户端），或读 PORT 命令参数按 p1×256+p2 换算。
7. 按题面格式拼出「本地端口_文件名」。

## PoC

```text
Wireshark 显示过滤器：
ftp                  # 控制通道命令/响应
ftp-data             # 数据通道（目录列表 / 文件内容）
ftp.request.command  # 列出全部 FTP 命令

原文截图可见的关键帧（192.168.233.131 为服务端，.128 为客户端）：
Frame 4   21 → 59470   Response: 220 ... Welcome to Pure-FTPd [privsep] ... No anonymous login
Frame 6   Request: USER ftp
Frame 8   Response: 331 User ftp OK. Password required
Frame 10  Request: PASS ftproot
Frame 12  Response: 230 OK. Current ...   # 截图列宽截断；完整为 Pure-FTPd 的 230 OK. Current restricted directory is /
Frame 14  Request: SYST      Frame 16  Response: 215 UNIX Type: L8
(其后)    Request: PORT ...                 # 主动模式，服务端回连客户端端口
Frame 26  FTP-DATA  Src Port 20 → Dst Port 54529   # 目录列表数据，FTP Data: drwxr-xr-x ...
(其后)    CWD default / LIST / RETR www.tgz → FTP-DATA 承载 www.tgz
Frame 70  Response: 221-Goodbye. You uploaded 0 and downloaded 1 kbytes.   # QUIT → 221
```

```bash
# tshark 等价
tshark -r ftp.pcapng -Y 'ftp.request.command' -T fields -e frame.number -e ftp.request.command -e ftp.request.arg
tshark -r ftp.pcapng -Y 'ftp-data' -T fields -e frame.number -e tcp.srcport -e tcp.dstport -e tcp.len
```

## 变体与关联

- 被动模式（PASV）：服务端在 227 响应里给出数据端口，由客户端去连；此时客户端本地端口是数据连接的源端口，而非目的端口。
- FTP 爆破流量分析见 [[ctf-forensics-wireshark-ftp-brute-230-stream-pass-count]]（230 定位成功登录、PASS 计数得尝试次数）；端口扫描中的 FTP banner 佐证见 [[ctf-forensics-wireshark-syn-scan-open-port-http-200]]。
- 导出的 FTP-DATA 未必是明文文件：按魔术字节判断压缩/加密格式后再解包；FTPS/SFTP 加密流量无法用此法还原。
- 边界：原文正文叙述的端口（49626）、文末答案（49623）与截图里的端口（数据连接 54529、控制连接 59470）互不一致，说明该实验的 pcap 随机或版本不同——数字以实际抓包为准，方法按机制取数。

## 检测与防御

- 取证侧：按 FTP/FTP-DATA 双通道分别看控制与数据，文件一律从 FTP-DATA 包回收；主动/被动模式都要用 PORT/PASV 或数据连接端口判断客户端端口。
- 防御侧：禁用明文 FTP，改 FTPS/SFTP；FTP 账号强口令并禁止匿名；网络侧监控 21 端口及主动模式下服务端回连客户端端口的异常连接。
