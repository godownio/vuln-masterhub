---
id: web-generic-jiasule-real-browser-session-chrome-cookie-decrypt-anti-bot-bypass
title: 加速乐新版反爬绕过：不模拟浏览器，用真实 Chrome 会话定时刷新保活 __jsl_clearance 并解密本地 Cookies 库供爬虫复用
type: scenario
domain: web
path: web/generic
technique: jiasule-real-browser-session-chrome-cookie-db-decrypt-bypass
tags:
- web
- anti-bot
- cookie
- chrome
- dpapi
- scraping
- pentest
- bypass
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V995
  verified_at: '2026-11-21T20:16:48+08:00'
  notes: 已对照原文与6张图核对：__jsl_clearance 521挑战、--user-data-dir/调试端口被判定非常用环境、正常浏览器200、Navicat查询v10 encrypted_value、Burp Match-and-Replace Response body注入刷新、图06的Local State取DPAPI密钥+nonce[3:15]+AESGCM解密代码均与卡一致；文章未声明受影响版本；与既有chromium-v10凭据解密卡为不同场景，已交叉引用；无sources/作者/文章ID。
url: /docs/web/generic/web-generic-jiasule-real-browser-session-chrome-cookie-decrypt-anti-bot-bypass/
draft: false
kb_aliases:
- 加速乐绕过
- 反反爬绕过加速乐
- __jsl_clearance 保活
- __jsluid_s
- 加速乐 521
- Chrome v10 Cookie 解密
- Local State DPAPI AES-GCM
- 真实浏览器会话复用
- selenium 环境指纹规避
---

## 一句话结论

新版加速乐用加密 JS 检查浏览器环境（用户数据目录、debug 模式等），非常用环境直接返回 521，且 `__jsl_clearance` 每 20–30 分钟失效；与其逆向混淆 JS 补环境，不如让真人在日常 Chrome 里正常打开目标站点并用定时刷新让页面自身持续续期 `__jsl_clearance`，再从 Chrome 本地 Cookies SQLite 库读 `encrypted_value`，按 Chrome 80+ 的 `v10` 方案（Local State 中 DPAPI 保护的 AES 密钥 + AES-GCM）解密，把新 cookie 喂给爬虫/爆破脚本——反爬侧能观察到的只有"真人每 5 分钟刷新一次页面"。

## 原理

- **加速乐 challenge 机制**：首次访问返回一段加密 JS 检查浏览器环境，通过后服务器下发 `__jsluid_s`/`__jsl_clearance` 等 cookie，凭 clearance 才能访问业务资源；clearance 约 20–30 分钟过期，过期或环境不符时返回 521，页面内的加密 JS 会向服务器刷新 clearance。
- **环境指纹点**：文中实测——Chrome 以 `--remote-debugging-port=9222 --user-data-dir="C:\selenium\AutomationProfile"` 启动（selenium/调试接管场景），站点判定"非常用环境"返回 521；不带 `--user-data-dir` 的正常启动则 200。即反爬在客户端 JS 里检查了 user-data-dir、调试端口、自动化特征等——模拟浏览器的路越走越窄。
- **思路转换（借真人会话）**：不模拟浏览器、不开 debug，直接在用户日常 Chrome 配置里登录目标站，用页面自刷新（约 5 分钟）持续触发加速乐 JS 续期 clearance；爬虫侧不直接与挑战 JS 对抗，而是从本地浏览器拿到已续期的 cookie。
- **Chrome 本地 Cookie 加密（Windows, Chrome 80+）**：Cookies SQLite 库的 `encrypted_value` 以 `v10` 开头，结构为 `v10(3B) + nonce(12B) + AES-256-GCM 密文`；AES 密钥保存在 Chrome `User Data/Local State` 的 `os_crypt.encrypted_key`（base64，解码后前 5 字节为 `DPAPI` 标记），去掉标记后用 Windows DPAPI `CryptUnprotectData` 解出 32 字节 AES key；对 `encrypted_value[15:]` 用 AES-GCM 解密即得明文 cookie（旧版本/无 v10 前缀的条目直接 DPAPI 解密）。
- **为什么能绕过**：clearance 的续期完全发生在真浏览器中，环境检测看到的是真实用户环境；爬虫在拿到 cookie 后用普通 HTTP 客户端复用即可。整个过程没有破解加密 JS，属于会话复用而非 JS 逆向。

## 触发条件

- 目标站点部署加速乐（或类似"加密 JS + 环境指纹 + clearance cookie 短 TTL"的 anti-bot），且爬虫需要登录态/业务数据。
- 攻击侧可操作一台装有日常使用 Chrome 的 Windows 主机（同一目标账号可在其中正常登录），能读取 Chrome 用户数据目录（`%LOCALAPPDATA%\Google\Chrome\User Data`）与 Local State。
- 页面允许被定时刷新（普通刷新即可；文中"console 内嵌 iframe 刷新"方式还依赖站点未设置 X-Frame-Options 等防框架措施）。
- 文中场景为授权渗透测试中爬取用户名用于口令爆破，clean 的账号登录前提成立。

## 利用步骤

1. **确认防护**：浏览器开发者工具 Network/Console 看到 `521` 与 `__jsl_clearance` 相关 cookie；用 `--user-data-dir` 或 debug 启动 Chrome 时稳定 521，正常启动 200，说明是环境指纹型 challenge。
2. **真浏览器登录与续期**：在用户日常 Chrome（不开调试端口、不挂 selenium）中新窗口登录目标站；在 Console 运行定时刷新脚本（把当前页面替换为 frameset 并每 N 秒重载，N 取 300 秒左右，小于 clearance 的 20–30 分钟 TTL），让页面在用户操作之外自动刷新；也可用 Burp Match-and-Replace 的 Response body（或 Flask 中转）向响应注入 `setTimeout(()=>location.reload(),300000)` 实现同样的自动刷新。
3. **读取并解密 cookie**：用 sqlite3 打开 `...\User Data\Default\Cookies`，`SELECT host_key,name,encrypted_value FROM cookies WHERE host_key LIKE '%target%'`；从 `Local State` 取 `os_crypt.encrypted_key`，base64 解码、去 5 字节 `DPAPI` 前缀、DPAPI 解出 AES key；对 `v10` 条目用 nonce=`data[3:15]`、密文=`data[15:]` 做 AES-GCM 解密，得到 `__jsluid_s`、`__jsl_clearance` 明文。
4. **爬虫复用**：把 `__jsluid_s`/`__jsl_clearance` 等 cookie 注入爬虫的 requests 会话访问目标数据接口；若返回 521，说明 clearance 已过期或环境被判定异常，重复第 2–3 步取新值。
5. **保持稳定的操作循环**：登录窗口保持开启并自动刷新（真人每 5 分钟看一眼即可），脚本侧定期执行 `get_cookie_from_chrome(host)` 刷新本地 cookie，形成"浏览器续期、脚本取用"的闭环。

## PoC

从 Chrome Cookies 库解密 `v10` cookie 的最小代码（Windows）：

```python
import json, base64, sqlite3, os
from win32crypt import CryptUnprotectData
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def get_aes_key(local_state_path):
    s = json.load(open(local_state_path, "r", encoding="utf-8"))["os_crypt"]["encrypted_key"]
    key = base64.b64decode(s)[5:]                      # 去掉 "DPAPI" 前缀
    return CryptUnprotectData(key, None, None, None, 0)[1]   # 32B AES key

def decrypt_v10(key, data):
    return AESGCM(key).decrypt(data[3:15], data[15:], None).decode()

def get_cookie_from_chrome(host, user_data):
    key = get_aes_key(os.path.join(user_data, "Local State"))
    con = sqlite3.connect(os.path.join(user_data, "Default", "Cookies"))
    rows = con.execute("select host_key,name,encrypted_value from cookies where host_key like ?", ("%"+host+"%",)).fetchall()
    out = {}
    for h, name, val in rows:
        out[name] = decrypt_v10(key, val) if val.startswith(b"v10") else CryptUnprotectData(val, None, None, None, 0)[1].decode()
    return out
```

Console 自动刷新（页内 frameset 循环重载，N 秒一次）：

```javascript
timeout=prompt("Set timeout (Second):"); count=0; current=location.href;
function reload(){ setTimeout('reload()',1000*timeout); count++;
  with(document){write('<frameset cols="*"><frame src="'+current+'"/></frameset>');void(close())}; }
setTimeout('reload()',1000*timeout);
```

代理注入版：Burp Match-and-Replace → Type 选 `Response body`，或 Flask 中转修改资源文件，向 HTML 注入 `<script>setTimeout(()=>location.reload(),300000)</script>`。

## 变体与关联

- 与 [[web-generic-curl-cffi-tls-fingerprint-akamai-bypass]] 对比：那条卡伪造 curl_cffi 的 TLS/JA3 指纹直连；本卡完全不碰指纹伪装，靠真人浏览器产出的合法会话来拿 cookie，二者可互补——本卡的弱点恰是后续请求端（python）的 TLS/UA 指纹与生成 cookie 的 Chrome 不一致。
- Chrome v10/v20 Cookie 与密码解密的通用原理、密钥导出方式与 Linux/macOS 差异见 [[pentest-privilege-escalation-chromium-v10-dpapi-credential-decrypt]]；本卡只把它作为"反爬会话复用"的支撑步骤，不展开凭据窃取面。
- 也可以走 JS 逆向路线（补环境执行 challenge JS 计算 clearance），但如原文所说"每次更新检查一遍浏览器环境"就要重做；本卡方法对 challenge JS 版本更新不敏感。
- 刷新实现变体：Console frameset 脚本（依赖页面可被框架嵌入）、Burp/中转代理注入刷新脚本、win32api 模拟键鼠定时刷新；若站点配置了 `X-Frame-Options: DENY`/CSP `frame-ancestors`，frameset 方式失效，可换代理注入或真实键盘操作。
- 放大面：同一思路适用于其它依赖"浏览器环境 + 短期 clearance cookie"的反爬/CDN 防护（如各类 JS challenge）；核心是"会话宿主是真浏览器，取数在外部脚本"。

## 检测与防御

- **绑定会话指纹**：把 `__jsl_clearance` 与签发时的 UA、TLS/JA3、HTTP/2 指纹、IP 绑定；当携带 clearance 的后续请求来自不同指纹栈（如 python requests 的 TLS）时重新挑战/拒绝——这是本手法最直接的克星。
- **缩短 TTL + 敏感操作再挑战**：对登录、列表枚举等敏感业务要求重新过 challenge 或二次验证，不依赖一次性 cookie 的长期有效性。
- **反框架与前端完整性**：站点设置 `X-Frame-Options: DENY` 与 CSP `frame-ancestors 'none'`，阻断 frameset/iframe 循环刷新；页面脚本检测异常刷新/控制台注入行为。
- **行为与频率侧**：按账号/IP 做请求频控与行为分析（真人刷新频率 vs 爬虫高频枚举），对批量用户名枚举做告警与封禁。
- **浏览器侧检测**：监控本地 Cookies 库被非浏览器进程读取（EDR），限制调试端口；企业环境可通过策略禁止用户数据目录被外部程序访问——但合法抓取/钓鱼软件常同时具备这些能力，需结合上下文。
