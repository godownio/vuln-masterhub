---
id: code-analysis-reverse-windows-pgoshell-go-c2-rc4-base64-field-protocol
title: PGoshell（Patchwork）Go 后门 C2 协议逆向与控制器仿真：固定 UA、RC4+Base64 两层字段与 17 条远控指令
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: pgoshell-go-c2-rc4-base64-field-protocol
tags:
- windows
- malware-analysis
- reverse-engineering
- rat
- patchwork
- apt
- c2
- go
- rc4
- base64
- http
- traffic-analysis
- command-control
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1166
  verified_at: '2026-12-13T14:58:03+08:00'
  notes: 已对照原文全文与全部43张截图核对：RC4密钥/固定UA/https://cartmizer.info与URI、HKCU WinTemp受控ID、ipwho.is主机画像、两层RC4+Base64信封、17条指令表与QueueUserAPC临时文件回传均一致；用原文样例离线复算通过（整包解出1||jYDJX_3Ahshd||...字段串，jYDJX_3Ahshd解出36P68T1O1、9v25...解出HK 46.232.120.206、7cP6...解出Success，响应解出c?d????????e|ifconfig）。已修正：受控ID明文笔误为36P68T1O1（原文正文与控制器日志一致）、C2为https且抓包为TLS1.3、uijjxqdzdele仅落盘%temp%无执行证据、复现程度改为大部分指令。未验证点：未执行样本，控制器TLS终止方式原文未说明。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-pgoshell-go-c2-rc4-base64-field-protocol/
draft: false
kb_aliases:
- PGoshell
- Patchwork PGoshell
- 白象 PGoshell 后门
- Winver.exe（PGoshell 样本）
- cartmizer.info
- QllXjxbyEvMuARVOztDiSZDNtQQb
- WinTemp 受控 ID
- PGoshell 远控指令表
---

## 一句话结论

Patchwork（白象）APT 的 Go 后门 PGoshell（样本 Winver.exe）以 HTTPS POST 到 `https://cartmizer.info/lkqnzntawldqjlwdxivsnemw` 轮询指令，请求固定 User-Agent `QllXjxbyEvMuARVOztDiSZDNtQQb`；载荷字段均使用「RC4（固定密钥 `0g8RXt137ODBeqPhTv2XYjgmnxUsijfc`）+ Base64」两层信封——整包先解出一层分隔字段串，字段再各自解一层明文；受控 ID 存于 `HKCU\Software\Microsoft\WinTemp` 的 `temp` 值并随上线包上报；按该协议自建控制端可仿真下发 17 条远控指令（shell 执行、文件上传/下载、截屏、Bypass-UAC 脚本、WMI 共享/域信息、shellcode 注入 notepad.exe、SMB/RDP 端口扫描等），案例复现了大部分指令。

## 原理

- **固定指纹与服务端**：请求统一带 UA `QllXjxbyEvMuARVOztDiSZDNtQQb`，C2 为 `https://cartmizer.info`（样本字符串为 https，抓包为 TLS 1.3），URI `/lkqnzntawldqjlwdxivsnemw`；复现日志中样本上线后先 GET `/`，随后周期性 POST 同一 URI。
- **受控 ID**：样本启动时检查 `HKCU\Software\Microsoft\WinTemp`；不存在则生成随机串、加密后写入 `temp` 值，存在则读取该值；该密文作为上线包字段上报（案例明文 ID 为 `36P68T1O1`，注册表中存放并上报的密文为 `jYDJX_3Ahshd`）。
- **主机画像**：样本访问 `https://ipwho.is/` 取 country_code 与 ip，与用户名、主机名、OS、PID、自身路径、架构一起上报；第一层解密后的字段串形如 `1||<受控ID密文>||<国家> <公网IP>||<域\用户>||<主机名>||<OS>||<PID>||<进程路径>||<架构>`，案例明文为 `1||36P68T1O1||HK 46.232.XXX.206||WIN-JMKXXXJC4OT\admin||WIN-JMKXXXJC4OT||Windows 7 Ultimate||3400||C:\Users\admin\Desktop\2.exe||64`。
- **两层 RC4+Base64 信封**：加密方向为 RC4（密钥是 32 字节字符串的 UTF-8 字节）后 Base64（URL-safe 字母表）；解密方向为 Base64 解码后 RC4。上线 POST 的 body 是单段 Base64，解一层后得到 `||`/`|` 分隔的字段串，字段值本身仍是 Base64+RC4，需再解一层；命令响应 body 则直接是 `|` 分隔的多段 Base64 密文，逐段解出指令。案例原文样例经复算验证：整包 `j8rlA5zQ...` 解出 `1||jYDJX_3Ahshd||9v25...`；字段 `jYDJX_3Ahshd`→`36P68T1O1`、`9v25XfO6hbRedIGoMW8-du4=`→`HK 46.232.120.206`、`7cP6CqDnxA==`→`Success`；响应 `3Yn9VvqriLhTZY//|18b6Bqvy3uA=||`→`c?d????????e|ifconfig||`。
- **指令与结果模型**：C2 下发 `<命令>|<参数1>|<参数2>`；样本执行后 POST JSON 结果 `{"cr":"1","res":"<RC4+Base64 结果>","ct":"<命令>","tid":"","suc":"1"}`，`res` 再解一层（如 `Success`、文件保存路径、"File Received"）。文件上传类命令会分多包 POST 内容，服务端回 "File Received"。
- **字符串形态坑**：部分命令名含字面 `?`（如 `c?d????????e`、`s?p????????t`）；Go 二进制中小端存储使 IDA 里出现反序字符串（如 `apcmjudk` 显示为 `kdujmcpa`、`sem...` 显示为 `ndhbnmes`），公开报告因此出现指令名顺序错误，逆向与写检测规则时需按字节序还原并做通配。
- **远控能力**：17 条指令覆盖命令执行、下载落盘/执行（可指定父进程 PID）、截屏、下载并隐藏窗口运行 PowerShell Bypass-UAC 脚本、指定文件上传、shellcode 注入 notepad.exe（直接注入与 QueueUserAPC 两种，后者把执行结果写入 `C:\Windows\Tasks\*.tmp` 或 `%temp%\pasomano.tmp` 再读取回传）、WMI `Win32_Share` 共享枚举、域控信息、下载 Solo.zip 解压执行 PowerShell 提权枚举脚本、SMB 与 RDP 端口扫描。

## 远控指令表

| 指令 | 参数 | 功能 |
| --- | --- | --- |
| `c?d????????e` | shell 命令 | 执行 shell 命令并回传结果 |
| `uwvtjpyvatmd` | URL、保存路径 | 下载文件到指定路径 |
| `uijjxqdzdele` | URL | 下载文件到 `%temp%` |
| `ppkjidlmspplloff` | URL、父进程 PID | 下载文件并以指定父进程执行 |
| `s?p????????t` | 无 | 屏幕截图并回传 |
| `undhpass` | URL | 下载 PowerShell Bypass-UAC 脚本并隐藏窗口执行 |
| `ldump` | URL、保存路径 | 下载文件到指定路径 |
| `ddmwbvctslqd` | 文件路径 | 校验文件存在后上传指定文件 |
| `pindhdgenfhj` | URL、模式参数 | 下载 shellcode 注入 notepad.exe 执行 |
| `shpjduhjenume` | 无 | WMI 枚举 `Win32_Share` 共享资源 |
| `getmdjfhhkjhsdfdc` | 无 | 获取域控信息 |
| `sryzsmensnum` | URL、脚本名 | 下载 Solo.zip 解压并执行其中 PowerShell 提权枚举脚本 |
| `setndjfnblt` | URL | shellcode 经 QueueUserAPC 注入 notepad.exe，结果写 `C:\Windows\Tasks\dd_Background7786329029.tmp` 回传 |
| `midhenhhmidfds` | URL | 同上，结果写 `C:\Windows\Tasks\BackgroundUsingMIMI.tmp` 回传 |
| `passsmkldfdmm` | URL | 同上，结果写 `%temp%\pasomano.tmp` 回传 |
| `semnbhdndfenum` | IP 范围、端口 | SMB 端口扫描 |
| `rdptidjkeephdnmak` | IP 范围、端口 | RDP 端口扫描 |

## 触发条件

- 分析/复现场景：已捕获 PGoshell 样本（如 Winver.exe），可在隔离 Windows 环境运行，并能把其到 `cartmizer.info` 的 HTTPS 流量劫持/重定向到自建控制器。
- 掌握固定 RC4 密钥、UA 与 URI，能解密抓包载荷并按格式构造响应指令。
- 样本能成功访问 `https://ipwho.is/`（公网 IP 获取失败会影响上线字段）。
- 控制器必须返回符合两层信封的指令载荷，样本才会继续执行并回传结果。
- 注意：真实投递链（钓鱼/装载器）不在本卡范围；复现的下载/注入命令仅在隔离环境使用。

## 利用（分析）步骤

1. 识别样本：Go 编写的 PE（原文样本名 Winver.exe），从初始化代码/字符串定位 C2 URL、RC4 密钥与固定 UA。
2. 隔离环境抓包：观察 GET `/` 与 POST `/lkqnzntawldqjlwdxivsnemw`，保存请求/响应 body。
3. 解密上线包：整包 Base64→RC4 得到字段串，按 `||` 拆分后再逐字段 Base64→RC4，还原受控 ID、国家/公网 IP、用户、主机、OS、PID、路径、架构；与注册表 `HKCU\Software\Microsoft\WinTemp\temp` 比对。
4. 自建控制器：对轮询 POST 返回按同样信封加密的 `<命令>|<参数1>|<参数2>`；接收结果 JSON，解 `res` 字段判断成功（`Success`、路径、`File Received` 等）。
5. 按指令表逐条验证能力；shellcode 类可用 msfvenom 生成验证载荷（原文用 `windows/x64` 载荷：`pindhdgenfhj` 注入 notepad.exe 后反弹 shell 成功；QueueUserAPC 变体用写临时文件的 exec 载荷验证输出回传）。
6. 提取检测要素：固定 UA、C2 域名/URI、RC4 密钥、注册表键、临时文件名与命令名特征，落地 IDS/EDR 规则。

## PoC

解密脚本（分析用；样例已在本地复算通过）：

```python
import base64
KEY = b"0g8RXt137ODBeqPhTv2XYjgmnxUsijfc"

def rc4(key, data):
    S = list(range(256)); j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]
    out = bytearray(); i = j = 0
    for b in data:
        i = (i + 1) % 256; j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) % 256])
    return bytes(out)

def dec(s: str) -> bytes:
    s = s.replace("-", "+").replace("_", "/")
    s += "=" * ((4 - len(s) % 4) % 4)
    return rc4(KEY, base64.b64decode(s))

# 第一层：整包 Base64 -> RC4 -> 字段串（含 || 分隔的二级密文）
# dec("<上线 POST body>") -> b"1||jYDJX_3Ahshd||9v25...||..."
# 第二层：字段 Base64 -> RC4 -> 明文
print(dec("jYDJX_3Ahshd"))                 # b'36P68T1O1'
print(dec("9v25XfO6hbRedIGoMW8-du4="))     # b'HK 46.232.120.206'
print(dec("7cP6CqDnxA=="))                 # b'Success'
```

结果回传 JSON（字段值示例）：

```json
{"cr":"1","res":"7cP6CqDnxA==","ct":"<命令>","tid":"","suc":"1"}
```

`res` 解一层即结果文本；`ct` 为对应命令名，`suc=1` 表示执行成功。

## 变体与关联

- 同组织其他后门：Patchwork 还使用 Protego RAT（.NET，Base64+RC4+12 轮减法二层加密）与 BADNEWS（双重 Base64+AES-CBC-128）等不同家族，C2 加密与协议形态各异，识别时应以 UA/URI/加密结构区分，见 `code-analysis-reverse-windows-protego-rat-c2-custom-crypto-protocol`、`code-analysis-reverse-windows-badnews-rat-double-base64-aes-heartbeat`。
- 同 actor 的另一款 Go 后门分析（goApollo，落地名同为 Winver.exe）采用 JSON 字段（ii/ii_uid/rip/arch）逐字段 RC4 + 固定长路径 POST，与本卡的 `||`/`|` 分隔字段信封和 cartmizer.info C2 不同，见 `pentest-c2-go-rc4-json-beacon-screenshot-c2`；两者可对照同一恶意软件线的协议迭代。
- 注入手法基础：QueueUserAPC/远程线程注入 notepad.exe 的通用实现见 `pentest-c2-remote-apc-dll-injection-existing-process` 等 APC 注入卡；本卡的「把 shellcode 结果写临时文件再回读」是后门侧的输出回传封装，不是独立新原语。
- 变体：样本换 C2/UA/密钥或改 Go 字符串混淆后，固定指纹失效；可按「HTTPS 单段高熵 Base64 POST + 上线字段含国家/公网 IP + ipwho.is 查询」组合识别。
- 边界：本卡依据公开分析与案例复现整理，未在本机运行样本；指令名中的 `?` 与字序问题需以实际样本为准。

## 检测与防御

- 网络检测：UA `QllXjxbyEvMuARVOztDiSZDNtQQb`、Host `cartmizer.info`、URI `/lkqnzntawldqjlwdxivsnemw`；POST body 为高熵 Base64、请求频率固定；进程外联 `ipwho.is` 查询后紧跟上线的组合。
- 主机检测：`HKCU\Software\Microsoft\WinTemp` 键被创建/读取；notepad.exe 出现 QueueUserAPC/远程线程注入后外联；出现 `C:\Windows\Tasks\dd_Background7786329029.tmp`、`BackgroundUsingMIMI.tmp`、`%temp%\pasomano.tmp`；临时目录下载的 exe 被执行（如 `%AppData%\Local\Temp\*.exe`）；子进程为隐藏窗口的 `powershell -NoProfile -ExecutionPolicy Bypass -File`。
- 防御：出口流量管控并封禁已知 C2/IOC；EDR 监控 APC/远程线程注入与 notepad.exe 异常行为；限制普通用户执行下载的临时文件并开启应用控制；邮件/下载入口检测 PGoshell 投递样本。
- 处置：发现上述 IOC 后隔离主机，排查 HKCU 注册表键、Tasks/temp 残留与网络回连记录，重置相关凭据。
