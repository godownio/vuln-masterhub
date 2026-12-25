---
id: web-generic-auth-cookie-dotnet-aes-xff-ip-key-admin-forgery
title: .NET AES 认证 Cookie 密钥由固定前缀 + X-Forwarded-For 客户端 IP 派生：默认密钥下伪造 Weiyum 管理员 JSON Cookie 接管后台
type: scenario
domain: web
path: web/generic/auth/cookie
technique: dotnet-aes-cookie-client-ip-key-forgery
tags:
- dotnet
- aspnet
- aes
- cookie
- xff
- key-derivation
- session-forgery
- admin-takeover
- auth
- json
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V982
  verified_at: '2026-11-20T23:41:01+08:00'
  notes: 已对照原文与19张图核对：WriteCookie(Weiyum, AES.Encode(JsonConvert.SerializeObject(...),60))、Encode默认密钥为打码前缀Wei...572~拼接Utils.GetClientIP()、GetClientIP取HTTP_X_FORWARDED_FOR首值再回退X_REAL_IP/REMOTE_ADDR、RijndaelManaged默认CBC/PKCS7与硬编码IV AreyoumySnowman?、XFF=127.0.0.1解密自身Cookie、Admin基类按Weiyu.ID查权限、GUID管理员ID ba2f...d49e21a及重新加密后进入后台均与原文与图一致；原文未给产品名与版本，未设affected_versions合理；PoC未执行
url: /docs/web/generic/auth/cookie/web-generic-auth-cookie-dotnet-aes-xff-ip-key-admin-forgery/
draft: false
kb_aliases:
- Weiyum Cookie 伪造
- .NET AES Cookie 伪造
- X-Forwarded-For 控制加密密钥
- GetClientIP 密钥派生
- AES.Encode 默认密钥
- 管理员 Cookie 伪造
- ASP.NET 任意用户登录
---

## 一句话结论

某 .NET 后台把用户/管理员对象序列化成 JSON 后用 AES 加密写入 `Weiyum` Cookie，密钥是“固定默认前缀 + `Utils.GetClientIP()`”，而 `GetClientIP()` 直接取 `X-Forwarded-For` 首值——密钥中的 IP 部分完全由客户端控制；IV 硬编码、默认前缀又跨部署复用，攻击者只要从同款系统的源码/DLL 拿到前缀，先用 `X-Forwarded-For: 127.0.0.1` 解密自己的 Cookie 验证算法，再把 JSON 里的 `ID` 换成数据库中的管理员 ID 重新加密回填，即可伪造管理员身份进入后台。

## 原理

- **Cookie 即身份**：登录成功后代码执行 `Utils.WriteCookie("Weiyum", AES.Encode(JsonConvert.SerializeObject(用户对象), 60))`；管理员登录走同一套加密，把管理员模型序列化后写入同名 `Weiyum` Cookie。服务端后续把解密出的 JSON 当作当前身份使用，没有服务端会话绑定或签名校验。
- **密钥由客户端输入参与派生**：`AES.Encode(string)` 内部调用 `Encode(encryptString, "<固定前缀>" + Utils.GetClientIP())`。`GetClientIP()` 的取值顺序是 `HTTP_X_FORWARDED_FOR` 首值 → `HTTP_X_REAL_IP` → `REMOTE_ADDR`，即请求头 `X-Forwarded-For` 可以完全决定密钥里的 IP 段；即使不走 XFF，攻击者自己的出口 IP 也是已知的，同样能算出密钥。
- **加密参数固定**：`RijndaelManaged` 默认 CBC/PKCS7，Key 取“前缀+IP”前 32 字节（不足补空格），IV 是硬编码的 16 字节常量（原文复现代码为 `AreyoumySnowman?`），输出 Base64。密钥前缀是该产品的默认值，同一套程序的不同客户部署共用——原文在“同款系统 A 网站”拿到源码后确认目标也使用默认密钥。
- **为什么能伪造任意身份**：这是可逆加密而非签名。攻击者掌握算法、默认前缀和 IV，就能解密自己的 Cookie 得到 JSON 结构，再按管理员模型字段构造对象、修改 `ID` 为主管 ID、重新加密；服务端解密后只按 JSON 里的 `ID` 查管理员表做权限判断（Admin 基类），并不验证该 Cookie 是否由本次登录签发，也不校验内容完整性。
- **管理员 ID 从哪来**：后台管理员不是固定的数字 1，而是一个 GUID（原文默认 admin 的 `AdminID` 形如 `ba2f...d49e21a`）。它本身不是密钥，但伪造管理员会话必须填对；原文通过同款 A 网站的 WebShell 查数据库得到，也可来自备份、SQL 注入、接口泄露。
- **灰盒思路**：从目标页脚“技术支持”等指纹用 FOFA `body=` 找同款系统，先打防护较弱的同款实例拿到源码/DLL（ILSpy 反编译）和数据库默认数据，再把密钥规则与管理员 ID 应用到目标站——这是本案例把黑盒变白盒的关键，但库中已有专门的信息收集/反编译卡（见关联）。

## 触发条件

- 目标 .NET/ASP.NET 应用使用该 AES 助手把用户/管理员 JSON 加密进 Cookie（原文为 `Weiyum`），并信任其中的身份字段。
- 加密密钥由固定默认前缀 + 客户端 IP 派生，IV 硬编码，且部署方未修改默认前缀；前缀可从源码、DLL、同款部署或配置泄露获得。
- 攻击者可注册/登录低权限账号取得自己的 Cookie 样本，并能设置 `X-Forwarded-For`（或知道自身出口 IP）。
- 需要伪造管理员时，已知一个真实存在的管理员 `ID`（同款站点数据库、备份、注入或泄露）。
- 服务端未对 Cookie 做额外 HMAC/服务端密钥签名，未把 Cookie 与登录会话绑定。

## 利用步骤

1. 用页脚“技术支持”字符串在 FOFA `body=` 反查同款系统，确认目标产品与同类部署（方法见 [[pentest-recon-supplier-tech-support-body-fofa]]）。
2. 从同款实例获取源码：WebShell/备份/任意文件下载拿到 DLL 或站点目录，用 ILSpy 反编译（方法见 [[pentest-recon-dotnet-dll-download-decompile-audit]]），定位登录控制器中的 `WriteCookie("Weiyum", AES.Encode(...))`。
3. 查看 `AES.Encode(string)` 与 `GetClientIP()`，记录固定前缀、IV、加密模式与 Cookie 名；确认目标是否使用同一默认前缀（原文实测目标与 A 网站一致）。
4. 验证密钥：代理/插件设置 `X-Forwarded-For: 127.0.0.1`，注册并登录目标，抓取 `Weiyum` Cookie，用“前缀+127.0.0.1”的 AES 解密，得到自己的用户 JSON 即证明可预测。
5. 构造管理员对象：按反编译出的管理员模型字段（`Type`、`UserName`、`RealName`、`IDCard`、`Password`、`Status`、`ID` 等）填写，`ID` 替换为已知管理员 GUID。
6. 用同一密钥与 IV 加密该 JSON，Base64 后替换 `Weiyum` Cookie，保持 `X-Forwarded-For: 127.0.0.1` 访问后台入口/Admin 路径。
7. 若返回“无权限”，多为 `ID` 不在管理员表或 JSON 字段/类型与模型不符：核对管理员 ID 来源与 JSON 序列化格式（大小写、日期格式、必需字段）后重试。
8. 验证管理员功能可用后即停止，清理 Cookie/痕迹并报告；不要修改业务数据。

## PoC

```python
import base64, json
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

prefix = '<从源码/DLL 得到的固定默认前缀>'   # 原文形如 Wei...572~，作者打码
ip = '127.0.0.1'                              # 由 X-Forwarded-For 控制
key = (prefix + ip)[:32].ljust(32, ' ').encode()
iv = b'AreyoumySnowman?'                      # 原文复现代码中的硬编码 IV

admin = {
    "Type": 0,
    "UserName": "<已知管理员账号>",
    "RealName": "<任意>",
    "Email": "test@example.com",
    "Tel": "13800000000",
    "IDCard": "<任意>",
    "Password": "<管理员密码哈希或任意值>",
    "Status": 1,
    "ID": "<管理员GUID>"                       # 关键：必须真实存在
}
raw = json.dumps(admin, separators=(',', ':')).encode()
ct = AES.new(key, AES.MODE_CBC, iv).encrypt(pad(raw, 16))
print(base64.b64encode(ct).decode())          # 写入 Weiyum Cookie
```

```http
GET /Admin/Index HTTP/1.1
Host: target
Cookie: Weiyum=<上一步 Base64>
X-Forwarded-For: 127.0.0.1
```

明文格式需与 `JsonConvert.SerializeObject` 输出一致（字段名/大小写、无多余空格、日期格式），必要时直接用反编译出的模型类在本地 .NET 中序列化。

## 变体与关联

- **同类“可逆 Cookie 即身份”**：[[web-generic-auth-myblog-hardcoded-aes-cookie-forgery]] 是 Java/MyBlog 的硬编码盐值 + 可预测 `uid=1`；本卡是 .NET 的“固定前缀 + 客户端 IP”派生密钥 + GUID 管理员 ID，触发条件与 PoC 不同。[[web-generic-auth-cookie-cbc-bitflip-iv-first-block-role-forgery]] 则是不掌握密钥时用 CBC 位翻转改身份，机制不同。
- **XFF 信任的另一面**：[[web-generic-auth-xforwarded-for-ip-whitelist-bypass]] 用 XFF 伪造来源绕过 IP 白名单；本卡用 XFF 决定加密密钥，使密钥可预测。
- **前置信息收集**：[[pentest-recon-supplier-tech-support-body-fofa]]（页脚技术支持反查同款系统）、[[pentest-recon-dotnet-dll-download-decompile-audit]]（DLL 下载 + ILSpy 白盒）。
- **管理员 ID 获取**：同款实例 WebShell/数据库、SQL 注入读管理员表、备份文件等；ID 不是密钥，但伪造管理员 JSON 时必须匹配。
- **变体**：密钥前缀若被改则需先拿到；若 Go/Java/PHP 等实现也把客户端 IP 拼进加密密钥，同样可按本思路从自身 Cookie 反推。

## 检测与防御

- **检测**：`Weiyum` Cookie 解密出的 `ID` 与登录会话/审计日志不匹配（同一会话 Cookie 身份突变）；请求携带 `X-Forwarded-For: 127.0.0.1`、`localhost` 或与真实来源不符的值；同一账号 Cookie 从不同 IP 重放；后台出现无对应登录事件的 Admin 会话；登录日志与访问日志的 IP 不一致。
- **防御**：不要把可逆加密当身份令牌——改用服务端 Session 或带服务端独立密钥的 HMAC/签名令牌（如 ASP.NET Forms Authentication/MachineKey 正确配置）；密钥绝不能包含客户端可控输入（XFF、IP、UA），更不能使用跨部署共用的默认前缀；每实例生成随机密钥并支持轮换；Cookie 绑定登录会话与服务端状态，校验签发来源；不信任未经代理校验的 `X-Forwarded-For`；管理员操作加二次认证与审计。
- **应急**：轮换加密密钥/MachineKey 并使全部 Cookie 失效、强制重登；排查 `Weiyum` Cookie 异常、XFF 伪造请求与后台无登录会话的管理操作；检查同款实例是否被拿源码/数据库，修复前置漏洞（文件上传、DLL 下载、WebShell）。
