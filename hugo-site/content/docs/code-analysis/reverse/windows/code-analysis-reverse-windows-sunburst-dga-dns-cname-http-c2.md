---
id: code-analysis-reverse-windows-sunburst-dga-dns-cname-http-c2
title: Sunburst 隐蔽 C2：GUID 自定义编码 DGA 域名 + DNS CNAME 引导 + 伪装证书/静态资源 HTTP 通道
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: sunburst-dga-dns-bootstrap-http-masquerade-c2
tags:
- windows
- c2
- dga
- dns
- http
- traffic-masquerade
- apt
- malware-analysis
affected_versions: SolarWinds Orion 2019.4.5200.9083（首个被感染版本，原文未给出结束版本）
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V954
  verified_at: '2026-11-18T05:43:39+08:00'
  notes: 已对照原文与图15-32核对：DnsRecords 的A/_type/length/cname 语义、CNAME不存在时IP末两字节写字段、random.Next(420,540)休眠、两种UA伪URL（pki/crl与字体名）、三种代理模式、Orion事件JSON、指令0-17、四种DGA方法、自定义Base32字符表ph2eifo3n5utg1j8d94qrvbmk0sai76c、Base64Decode换表rq3gsalt6uliyfzop572d49bnx8cvmkewhj与0_-、1722条域名、GUID分割拼接归因均与原文/截图一致。affected_versions 与原文首个被感染版本2019.4.5200.9083一致。修正：『换表方式编码』明确为Base64Decode换表算法。未验证点：自定义Base64Decode完整映射未在原文给出，Python PoC仅复刻Base32编码逻辑，维持confidence=medium。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-sunburst-dga-dns-cname-http-c2/
draft: false
kb_aliases:
- Sunburst DGA
- avsvmcloud 域名
- DNS CNAME 上线
- 伪装 CRL 请求
- Orion 事件伪装 JSON
- Sunburst C2 指令集
---

## 一句话结论

Sunburst 的 C2 分两层：先用 GUID 与计算机域名经自定义编码拼出的 DGA 域名发起 DNS 查询完成“上线引导”（CNAME 或 IP 末两字节编码代理类型、URL 类型和延迟），再与 CNAME 指向的服务器建立伪装成 Windows 证书吊销检查或 SolarWinds 静态资源请求的 HTTP 通道；DGA 域名可反解出受害组织的 AD 域名，用于归因。

## 原理

- **GUID 来源**：`GetOrCreateUserID` 组合设备信息（MachineGuid、首个网卡 MAC）、域名和注册表值，做 MD5 后异或成 64 位值；GUID 无法反推 MAC，但同一 GUID 会出现在同一受害者的多个 DGA 域名中。
- **DGA 第一段格式**：`CreateSecureString(GUID)` + 一个 `CreateString` 生成的字符 + 域名编码 + `.appsync-api.<region>.avsvmcloud.com`，region 在 eu-west-1、us-west-2、us-east-1、us-east-2 中四选一。
- **域名编码两路**：状态为 New 时用 `GetCurrentString`/`GetPreviousString`，计算机 AD 域名以 `"00" + Base64Encode(域名)` 或直接以 Base64Decode 换表算法编码；Append 状态用 `GetNextStringEx`/`GetNextString`，只保留 GUID 段并混入进程列表哈希等状态。`"00"` 标志用于在分析时选择对应的解码算法。
- **两个伪装成 Base64 的自定义算法**：`CryptoHelper.Base64Encode` 实为自定义 Base32（按 5 位一组查字符表 `ph2eifo3n5utg1j8d94qrvbmk0sai76c`，可带随机填充位）；`CryptoHelper.Base64Decode` 使用另一张字符表 `rq3gsalt6uliyfzop572d49bnx8cvmkewhj` 并处理 `0_-` 特殊字符，名字与真实算法不符，增加逆向误导。
- **DNS 引导**：查询 DGA 域名后，若响应中没有 CNAME，则解析返回 IP 的最后两个字节并写入 `DnsRecords`：`length` 表示控制阶段使用的代理类型，`_type` 表示 URL 与响应解码方式，`A` 表示后续 DNS 请求间隔；若存在 CNAME，则把 CNAME 作为 HTTP 主机。查询失败时随机休眠 7–9 小时（代码为 `random.Next(420, 540)` 分钟），DGA 生成间隔为 1–3 分钟、30–120 分钟或 420–540 分钟。
- **HTTP 伪装**：两种 User-Agent，一种对应 Windows 检查证书吊销列表的正常行为（伪 URL 形如 `pki/crl/<随机数><证书相关词><随机数>.crl`），另一种伪装 SolarWinds 正常请求/静态资源（伪 URL 使用字体名如 opensans、noto、sourcecodepro、sourceserifpro 等）。出网依次尝试无代理（Direct）、系统代理（`WebRequest.GetSystemWebProxy`）和 SolarWinds 自身代理配置三种模式。
- **伪装 JSON**：请求体包含 userId、sessionId 以及 `steps` 数组，字段伪装成 Orion 事件（Timestamp `/Date(...)/`、Index、EventType "Orion"、EventName "EventManager"、DurationMs、Succeeded、Message 为编码数据），混入大量无关字段。
- **指令集**：0 空闲、1 退出、2 设置延迟、3 收集系统信息（主机名/用户名/OS 版本/MAC/IP/DHCP/域）、4 上传系统信息、5 启动进程、6 枚举进程、7 结束进程、8 枚举文件、9 追加写文件（Base64 解码，写后延迟 1–2 秒）、10 判断文件存在、11 删除文件、12 计算 MD5、13 读注册表、14 写注册表、15 删除注册表值、16 枚举注册表子项与值、17 重启。
- **归因解码**：取 DGA 域名第一段，按 GUID 前缀与 `"00"` 标志选择解码方式，还原 AD 域名；域名过长时同一 GUID 会把域名拆到多个标签（如 offset 0 与 offset 35），按 GUID 分组拼接即可还原完整域名。公开的 1722 条 DGA 域名经解码可对应到大量政府/企业 AD 域名。

## 触发条件

- 环境自检全部通过，样本进入 C2 阶段并允许 DNS/HTTP 出网。
- DGA 域名可被解析：攻击者控制对应域或 DNS 转发链；受害机 DNS 能返回 CNAME/地址。
- CNAME 指向的 C2 服务器在线，或 IP 末两字节编码的代理/URL/延迟参数有效。
- 分析者已获得 DGA 域名样本或网络日志，希望解码/归因。

## 利用步骤

1. 从样本或 DNS 日志提取 DGA 域名，取第一个标签。
2. 识别结构：前 15 个字符左右为 GUID 编码，其后一个字符为 `CreateString` 生成，再向后查找 `"00"` 标志。
3. 按标志选择解码：`"00"` 开头走后一路自定义解码，否则走自定义 Base32 解码；字符表分别为 `rq3gsalt6uliyfzop572d49bnx8cvmkewhj` 与 `ph2eifo3n5utg1j8d94qrvbmk0sai76c`。
4. 对同一 GUID 的多个域名按 offset 拼接，还原被拆分的长域名。
5. 在流量侧关联：DGA DNS 查询 → CNAME 响应 → 带伪装 UA 的 HTTP(GET/POST) → JSON `steps`/`Message` → 指令编号（0–17）。
6. 用解码出的组织域名、GUID 做受害者归因与同类样本关联。

## PoC

无完整可执行 PoC（样本未公开复现）。自定义 Base32 编码可按下述逻辑复刻（对应反编译中的字符表与 5 位分组）：

```python
CHARSET = "ph2eifo3n5utg1j8d94qrvbmk0sai76c"

def b32_encode(data: bytes) -> str:
    out, num, bits = [], 0, 0
    for b in data:
        num |= b << bits
        bits += 8
        while bits >= 5:
            out.append(CHARSET[num & 31])
            num >>= 5
            bits -= 5
    if bits:
        out.append(CHARSET[num & 31])
    return "".join(out)
```

另一路解码使用换表 `rq3gsalt6uliyfzop572d49bnx8cvmkewhj` 与 `0_-` 特殊字符处理，需结合样本中的完整映射还原。

## 变体与关联

- 与 DNS 隧道/域名轮换类 C2 卡不同：DNS 只用于上线引导，指令与数据走伪装 HTTP。
- 与“流量伪装/重定向器”类卡互补：本卡伪装的是 URL 语义（CRL、字体静态资源）与 JSON 业务字段（Orion 事件），而非 TLS 指纹。
- 与 Sliver DNS Canary 卡对照：两者都利用 DNS 可观测性，但 Sunburst 的 DNS 是 C2 引导，canary 是分析预警。

## 检测与防御

- 检测：DNS 日志中出现 `.appsync-api.<region>.avsvmcloud.com` 或随机第一段域名；查询后紧跟对 CNAME 主机的 HTTP；HTTP 请求 URL 形如 `pki/crl/*.crl` 或字体路径但目标非常规 CDN；JSON 内含 `EventType: Orion`/`EventName: EventManager`/`steps` 等异常组合。
- 防御：对业务主机出网做域名白名单；监控 SolarWinds Orion 进程的异常 DNS/HTTP 行为；封禁已知 avsvmcloud.com 相关 IOC 并回溯历史 DNS。
- 狩猎：用 DGA 解码还原受害域名，按 GUID 关联同源样本；关注同一 GUID 拆分域名的拼接规律。
- 应急：发现 DGA 域名解析后按已失陷处置，排查 TEARDROP 等后续载荷与横向移动痕迹。
