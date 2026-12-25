---
id: defense-detection-macos-adware-mitmproxy-ca-inject-ioc
title: macOS 广告注入恶意软件检测与 IOC：spi.app/spid*.plist/~/Library/SPI，~/.mitmproxy 与钥匙串中 mitmproxy 根证书（Always Trust），安装/卸载期授权弹窗
type: scenario
domain: defense
path: defense/detection
technique: macos-adware-mitmproxy-ca-inject-ioc
tags:
- macos
- detection
- ioc
- adware
- malware
- mitmproxy
- root-ca
- certificate-trust
- launchagent
- system-proxy
- keychain
- threat-hunting
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1413
  verified_at: '2026-12-20T07:52:36+08:00'
  notes: 已对照原文与截图核对：IoC、证书序列号/有效期与授权弹窗文本一致。
url: /docs/defense/detection/defense-detection-macos-adware-mitmproxy-ca-inject-ioc/
draft: false
kb_aliases:
- OSX.SearchAwesome 检测
- spi.app 广告软件
- spid-uninstall.plist 检测
- spid.plist 检测
- ~/.mitmproxy 排查
- mitmproxy 根证书 钥匙串
- 证书信任设置 弹窗
- macOS 代理劫持 IOC
---

## 一句话结论

检测/排查 macOS 端点上的 OSX.SearchAwesome 系广告注入软件：文件侧查 `/Applications/spi.app`、`~/Library/LaunchAgents/spid.plist`、`~/Library/LaunchAgents/spid-uninstall.plist`、`~/Library/SPI/`；mitmproxy 侧查 `~/.mitmproxy/` 与登录钥匙串里 `CN=mitmproxy` 的自签根证书（custom trust settings → Always Trust）；行为侧看安装时连续出现的「Certificate Trust Settings」与「spi 修改系统网络配置」授权弹窗、删除 App 时 4 次 `networksetup` 授权弹窗与对 `www.searchawesome.net/uninstall.php` 的请求，以及系统 HTTP/HTTPS 代理是否指向本机异常端口。

## 原理

- **检测抓手来自 MITM 的必要组件**：广告软件要解密 HTTPS 并在页面注入脚本，必须在主机落地受信任根证书、mitmproxy、系统代理与 LaunchAgent 持久化——这些位置和内容有稳定特征，不依赖样本哈希也能查。
- **文件特征（原文 IoC）**：`/Applications/spi.app`、`~/Library/LaunchAgents/spid-uninstall.plist`、`~/Library/LaunchAgents/spid.plist`、`~/Library/SPI/`；`~/.mitmproxy/` 是安装了 mitmproxy 的标志。
- **证书特征（原文截图）**：登录（login）钥匙串里的 `mitmproxy Root certificate authority`，Subject/Issuer 为 `CN=mitmproxy, O=mitmproxy`（自签），序列号 `15402517713981`，Version 3，`SHA-256 with RSA Encryption`（1.2.840.113549.1.1.11），有效期 2018-10-20 19:42:51 EDT 至 2021-10-21 19:42:51 EDT，带 custom trust settings，`When using this certificate: Always Trust`。
- **安装/卸载期的授权弹窗（原文截图）**：安装时依次弹「You are making changes to your Certificate Trust Settings」（允许改证书信任）与「spi is trying to modify the system network configuration」（允许 SPI 改网络配置）；卸载清理脚本调 `networksetup` 时弹 4 次「networksetup is trying to modify the system network configuration」并反复要求输入密码。这些弹窗序列本身就是强异常信号。
- **代理与行为**：恶意软件通过系统网络配置把 `Wi-Fi`/`Ethernet` 的 HTTP/HTTPS 代理指向本机 mitmproxy（卸载脚本 `networksetup -setwebproxystate/-setsecurewebproxystate ... off` 可反证）；mitmproxy 的 `inject.py` 会删除 `content-security-policy`/`content-security-policy-report-only` 响应头并注入远程 script（地址含 `chaumonttechnology.com/ia/script/d.php?...`）。
- **为什么只删 App 不够**：原文指出 Malwarebytes 只检测并移除了 OSX.SearchAwesome 的组件，并未移除开源 mitmproxy 及其组件；删除 `/Applications/spi.app` 虽会触发 `spid-uninstall.plist` 清理脚本（关代理、上报卸载、删偏好与两个 plist），但 mitmproxy 与根证书仍可能留在机器上，被其他恶意软件复用，必须人工从钥匙串移除 mitmproxy 证书。

## 触发条件

- 需要 macOS 终端文件/lanchd/钥匙串遥测或可对主机/镜像做静态检查；样本/主机在授权分析或应急响应范围内。
- 用户报告浏览器出现异常广告、异常跳转，或系统出现不明的证书信任/网络配置授权弹窗。
- 能检查系统代理配置（`networksetup -getwebproxy`、`scutil --proxy`）与浏览器收到的 HTML 响应。

## 利用步骤

（检测与排查步骤）

1. **文件**：查 `/Applications/spi.app`、`~/Library/SPI/`、`~/Library/LaunchAgents/spid.plist`、`~/Library/LaunchAgents/spid-uninstall.plist`、`~/.mitmproxy/`。
2. **launchd**：`launchctl list | grep -i spid`；`plutil -p ~/Library/LaunchAgents/spid-uninstall.plist` 看内联脚本是否含 `networksetup -setwebproxystate`、`searchawesome.net/uninstall.php`、`defaults delete com.searchpage.spi`。
3. **证书**：`security find-certificate -c mitmproxy -a`、钥匙串访问查看 `mitmproxy Root certificate authority` 与 custom trust settings；`security dump-trust-settings` 查异常信任项。
4. **代理**：`networksetup -getwebproxy Wi-Fi`、`networksetup -getsecurewebproxy Wi-Fi`（及 `Ethernet`）、`scutil --proxy`，看是否指向本机非预期端口。
5. **进程/产物**：mitmproxy/mitmdump/python 进程与 `~/.mitmproxy/` 目录；`defaults read com.searchpage.spi` 是否残留 version/aid/unique_id。
6. **网络/内容**：对 `chaumonttechnology.com`、`searchawesome.net` 的访问；浏览器收到的 HTML 缺失 CSP 响应头、`</body>` 前多出陌生 script。
7. **处置**：先 `launchctl unload`/删除两个 LaunchAgent plist，再删 App 与 `~/Library/SPI/`；关闭系统代理；删除 `~/.mitmproxy`；从登录钥匙串删除 mitmproxy 证书并清除信任设置；重置可能泄露的 Cookie/口令。

## PoC

IOC（原文）：

```text
# 感染文件
/Applications/spi.app
~/Library/LaunchAgents/spid-uninstall.plist
~/Library/LaunchAgents/spid.plist
~/Library/SPI/

# mitmproxy 标志
~/.mitmproxy/

# 注入脚本与卸载回传域名
https://chaumonttechnology.com/ia/script/d.php?uid=<uid>&a=3675&v=a1.0.0.25
http://www.searchawesome.net/uninstall.php?un=1&v=<version>&reason=&unique_id=<id>&aid=<aid>
```

mitmproxy 根证书（原文截图）：Subject/Issuer `CN=mitmproxy, O=mitmproxy`；Serial `15402517713981`；Version 3；`SHA-256 with RSA Encryption`；Valid From 2018-10-20 19:42:51 EDT；Valid Until 2021-10-21 19:42:51 EDT；custom trust settings，Always Trust。

## 变体与关联

- 本样本攻击手法：[[pentest-lateral-movement-macos-adware-mitmproxy-ca-csp-strip-script-inject]]（受信 CA + 系统代理 MITM 注入脚本）、[[pentest-persistence-macos-dual-launchagent-uninstall-watchdog-cleanup]]（双 LaunchAgent 与卸载看门狗）。
- 其它 macOS 恶意软件检测：[[defense-detection-cointicker-evilosx-eggshell-macos-backdoor-ioc]]、[[defense-detection-hzrat-macos-c2-traffic-protocol]]。
- 同类 MITM 信任滥用：[[pentest-lateral-movement-arp-dns-hijack-mitmproxy-transparent-intercept]]、[[pentest-c2-edr-management-https-mitm-anti-tampering-disable]]。
- 变体：类似恶意软件可能换用自签 CA 名字、其他代理工具（Charles/Burp/Fiddler）或不同目录；检测应以「证书信任设置异常 + 系统代理指向本机 + 响应的 CSP 头被删/页面被注入 script」等行为为主，IOC 为辅。

## 检测与防御

- 终端：EDR 监控 `~/Library/LaunchAgents` 新增 plist、`security add-trusted-cert`/钥匙串信任设置修改、`networksetup -setwebproxy`/`-setsecurewebproxy` 与 `~/.mitmproxy` 创建；对安装期「Certificate Trust Settings」授权弹窗与卸载期 4 次 `networksetup` 授权弹窗告警。
- 网络：封禁 `chaumonttechnology.com`、`searchawesome.net`；检测 HTML 响应 CSP 头被剥离/尾部被插入 script。
- 加固：MDM 限制根证书信任与网络代理配置；用户不要对意外的证书信任设置授权框输入管理员密码；浏览器启用证书固定/HSTS。
- 响应：按上述 1–7 步清理；确认感染后检查是否已被注入脚本窃取过凭据，并重置相关账号。
