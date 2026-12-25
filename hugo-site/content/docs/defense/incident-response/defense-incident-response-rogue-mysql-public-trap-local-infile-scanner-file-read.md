---
id: defense-incident-response-rogue-mysql-public-trap-local-infile-scanner-file-read
title: 公网 3306 伪造 MySQL 服务端被动反击：任意查询都回 0xFB LOCAL INFILE 请求包，反向读取扫描器与连入方本机文件
type: scenario
domain: defense
path: defense/incident-response
technique: rogue-mysql-public-trap-local-infile-client-file-read
tags:
- mysql
- honeypot
- counter-attack
- rogue-server
- load-data-local-infile
- protocol
- client-side
- file-read
- scanner
- twisted
- bettercap
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1401
  verified_at: '2026-12-20T01:05:12+08:00'
  notes: 已对照原文核对机制、步骤、PoC 包 hex 与截图；原文未提 JDBC/Navicat 开关，已改为通用常识补充标注。未验证点：未复现公网 3306 陷阱。
url: /docs/defense/incident-response/defense-incident-response-rogue-mysql-public-trap-local-infile-scanner-file-read/
draft: false
kb_aliases:
- 伪造 MySQL 服务端 3306 陷阱
- 恶意 MySQL 服务端读扫描器文件
- 0xFB LOCAL INFILE 请求包
- LOAD DATA LOCAL INFILE 读取客户端文件
- MySQL 协议四包最小实现
- Twisted 伪造 MySQL 服务端
- GitHub 假配置诱捕 MySQL 连接
- Rogue MySQL Server 反击
---

## 一句话结论

把伪造的 MySQL 服务端直接开在公网 3306 上（不看账号口令，握手后直接回登录 OK）：连入客户端在登录后发出的第一个查询（版本探测等）会被服务端用一个「LOCAL INFILE 请求包」（payload 首字节 `0xFB` + 目标文件路径）顶替应答，凡是声明了 CLIENT_LOCAL_FILES 能力（local_infile 开启）的客户端就会把本机指定文件（`/etc/passwd`、`/etc/hosts` 等）原样上传给服务端；原文实测能读到全球扫描器所连主机上的文件，形成对扫描器/连入方的反向文件读取。同一陷阱也可用 GitHub 假代码里的数据库配置引流（原文为设想，仅见一条疑似连接）。

## 原理

- **方向反转的 LOCAL INFILE**：`LOAD DATA LOCAL INFILE` 在 MySQL 协议里由服务端在应答一个查询时下发请求包（payload 首字节 `0xFB` + 文件路径），客户端读取该本地路径，并把内容作为后续数据包上传。文件由「连接方」（客户端）读，因此恶意服务端能让连入者交出自己主机上的任意可读文件。
- **客户端按服务端的应答行动**：MySQL 协议中客户端不为自己的请求保存状态，只按服务端返回的响应执行操作。服务端不必等客户端真的发过 `LOAD DATA LOCAL INFILE` 语句——客户端在登录完成后几乎都会立即发一个查询（例如查询服务端版本），恶意服务端把这个查询的应答直接换成 `0xFB` 请求包即可，因此几乎所有 MySQL 客户端都在影响面内。
- **握手与能力位**：客户端登录包携带 capability flags，其中 CLIENT_LOCAL_FILES（0x80）表示允许本地文件加载。服务端读登录包即可判断该客户端能否被读取（Bettercap 的模块就读登录包 capability 字节并打印 “can use LOAD DATA LOCAL”，同时从登录包固定偏移解析用户名）。
- **最小四包协议**：自写服务端只需四类响应——Greeting（协议版本 10 + 版本串 + salt + 能力位）、登录应答 OK（seq 2）、`0xFB` 读文件请求（seq 1）、收到文件后的第二个 OK（seq 4）。序列号对应：问候 seq 0 → 客户端登录 seq 1 → 服务端 OK seq 2；之后客户端首个查询 seq 0 → 服务端 `0xFB` 请求 seq 1 → 客户端文件内容包 seq 2 → 客户端空包（seq 3）终止 → 服务端 OK seq 4。这就是 Twisted 这类每连接状态机只写 4 个响应就够的原因。
- **为什么开在 3306 能“钓”到扫描器**：公网 3306 常年被全网扫描/爆破，扫描器多用真实 MySQL 客户端或驱动发起连接，并在登录后发探测查询；若其客户端库默认允许 local_infile（老版本 libmysqlclient、mysql CLI、脚本较常见），就会按 `0xFB` 请求上传自身主机文件。整个过程不依赖口令蜜罐——服务端对任意账号直接回 OK。
- **客户端前提（原文提示）**：macOS 安装版 MySQL 客户端默认关闭本地文件上传，需要手动加 `--enable-local-infile` 才触发。（版本声明仅见此出处；新版 JDBC 驱动默认 `allowLoadLocalInfile=false` 等为通用常识补充，非原文。）

## 触发条件

- 反制方在公网可访问地址部署伪造 MySQL 服务端（3306 或任意端口），对任意账号口令都完成握手并回登录 OK；
- 有客户端实际连入并发出登录后的第一个查询（公网 3306 会有大量扫描器与自动化工具主动连入，无需诱骗）；
- 该客户端开启或默认允许 local_infile（声明 CLIENT_LOCAL_FILES 能力位）；
- 服务端下发的路径在客户端当前用户权限下可读（Linux 的 `/etc/passwd`、`/etc/hosts` 等均为普通用户可读）；
- 引流变体（原文为设想，未实证）：把带某企业特征（内部配置/代码）的假仓库放到 GitHub，并在 MySQL 配置里写攻击者服务器的地址端口和假密码；企业代码监控方审阅代码时连接该地址即落入陷阱。

## 利用步骤

1. 在公网主机监听 3306 启动伪造 MySQL 服务端：可用 `bettercap` 的 `mysql.server` 模块（`set mysql.server.infile /etc/hosts; mysql.server on`，另有 outfile、address、port 参数），或用 Rogue-MySql-Server 类 Python 脚本，或按四状态机自写（见 PoC）。
2. 连接建立后发 Greeting（协议 10 + 版本串如 5.6.x/5.7.x + salt + 能力位，长度字段正确即可）；客户端回登录包后直接回登录 OK（seq 2，不校验账号口令），并从登录包 capability 位确认对方是否声明 CLIENT_LOCAL_FILES。
3. 等待客户端登录后的第一个查询包；不回查询结果，直接回 `0xFB + 文件路径` 请求包（seq 1，包长 = 路径长度 + 1）。
4. 读取客户端随后上传的包：去掉包头与尾部终止空包后即文件内容（Bettercap 取 `readBuffer[4:read-4]`，Twisted 版取 `data[4:-4]`），记录来源 IP 与文件内容。
5. 轮换或重复下发不同路径（`/etc/passwd`、`/etc/hosts`，也可指定其他绝对路径），每连接读一个文件后回第二个 OK 并断开。
6. 观测：公网 3306 很快收到大量扫描服务连接，部分客户端因 local_infile 关闭或未上传内容读不到文件；原文截图记录了谷歌云主机 `/etc/hosts`、俄罗斯扫描器的握手-读文件日志片段与疑似某公司的请求。

## PoC

最小 Twisted 四状态服务端（略去日志、落盘与 `filename` 轮换）：

```python
from twisted.internet.protocol import Protocol

GREETING = bytes.fromhex('<任意合法握手包：协议10 + 版本串 + salt 等>')  # 可用真实 MySQL 抓包
LOGIN_OK = bytes.fromhex('0700000200000002000000')  # len=7 seq=2 OK
FILE_OK  = bytes.fromhex('0700000400000002000000')  # len=7 seq=4 OK

class MySQLProtocol(Protocol):
    def __init__(self):
        self.state = 'FIRST_RESP'; self.name = None

    def connectionMade(self):                      # 收到连接 → 服务端问候
        self.transport.write(GREETING)

    def dataReceived(self, data):
        if self.state == 'FIRST_RESP':              # 收到客户端登录包 → 回登录 OK
            self.transport.write(LOGIN_OK); self.state = 'FILE_READ'; return
        if self.state == 'FILE_READ':               # 收到首个查询 → 回 0xFB 读文件请求
            filename = self.name or '/etc/passwd'
            dump_file = chr(len(filename) + 1).encode() + bytes.fromhex('000001fb') + filename.encode()
            self.transport.write(dump_file); self.state = 'SECOND_RESP'; return
        if self.state == 'SECOND_RESP':             # 收到上传内容 → 取 data[4:-4]，回 OK 断开
            self.content = data[4:-4]
            self.transport.write(FILE_OK); self.transport.loseConnection()
```

- `0xFB` 请求包结构：`[1 字节包长 = 1 + len(path)] [00 00 01 序列号] [FB] [路径]`（路径 ≥251 字节时需改用 3 字节长度编码）。
- 也可直接用 Bettercap 模块（`mysql.server.infile` / `mysql.server.outfile` / `mysql.server.address` / `mysql.server.port`）或 Rogue-MySql-Server 的 Python 脚本完成同样流程。
- 通用版本可在 `FIRST_RESP` 解析登录用户名、在 `SECOND_RESP` 将 `data[4:-4]` 按来源 IP 落盘，并按连接轮换下一次的读取路径。

## 变体与关联

- **同一 0xFB 陷阱的其他用法**：[[defense-incident-response-mysql-rogue-server-local-infile-client-file-read]]（弱口令蜜罐 + Windows 取证文件 win.ini/PFRO.log/微信/Chrome，用于攻击者溯源画像）、[[pentest-c2-mysql-honeypot-aggressor-prop-cs-credential-takeover]]（读 `.aggressor.prop` 拿 Cobalt Strike TeamServer 凭据）、[[web-java-component-aj-report-datasource-testconnection-jdbc-local-infile-read]] 等（把「连接地址可控」的 Web 功能指向恶意 MySQL 服务端读 Web 服务器文件）。
- **诱饵变体（本文设想，未实证）**：GitHub 投假代码 → 企业代码监控方看到配置里的数据库密码 → 连接攻击者的 3306 → 落入 `0xFB` 请求；原文只记录一条“疑似某公司的请求、可惜没读到文件”的日志。类似引流思路见 [[defense-detection-honeypot-salience-traffic-diversion]]（GitHub 伪泄露代码引流公网蜜罐）。
- **UNC 路径线索（仅参数说明，未演示）**：Bettercap 的 `mysql.server.infile` 参数注明支持 UNC 路径，其代码在路径以 `\` 开头时打印 “NTLM ... relayed” 日志——Windows 客户端被要求读取 UNC 路径时会向指定 SMB 主机发起 NTLM 认证，可用于嗅探/中继；本文未实测，仅列线索。
- **反向场景**：任何「可控制连接目标」的受害 Web 功能（数据库地址测试、重装向导、数据源管理）都能被同一服务端读取受害服务器文件——见 [[web-generic-sqli-tinyshop-reinstall-dbhost-rogue-mysql-localfile-read]] 等。
- **限制**：客户端关闭 local_infile（macOS 安装版默认关闭，需 `--enable-local-infile`）时读不到；只能读客户端运行用户可读的文件；原文 Bettercap 模块 TODO 注明不支持二进制与 >16KB 文件，Twisted 版按一次 read 切片也需按包重组才可靠。

## 检测与防御

- **客户端侧**：默认禁用 local_infile（mysql 客户端不要缺省加 `--local-infile`/`--enable-local-infile`，程序侧设 `allowLoadLocalInfile=false`/关闭 CLIENT_LOCAL_FILES 能力位）；无论配置从哪里来，都不要对不可信/陌生 host:port 发起 MySQL 连接（包括从 GitHub 等公开来源复制的“数据库配置”）。
- **企业代码监控侧**：把从公开 GitHub 仓库发现的数据库凭据当可疑诱饵处理——不要用生产客户端直连配置里的地址；先在隔离环境用禁用 local_infile 的最小客户端验证，或先溯源地址归属。
- **检测**：监控出网 3306 连接目标是否为新出现/未登记 IP；对「MySQL 握手后首个查询应答处返回 `0xFB`、后续数据包非 ResultSet」的流量做特征告警；蜜罐日志中来源 IP 与上传内容用于溯源研判。
- **加固**：公网自动化扫描资产避免使用默认开启 local_infile 的旧客户端库；确需服务端功能时在真实服务端配置中关闭 local_infile，避免被恶意服务端反向读取。
