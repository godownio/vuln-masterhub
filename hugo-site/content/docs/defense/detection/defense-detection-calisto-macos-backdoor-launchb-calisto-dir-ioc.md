---
id: defense-detection-calisto-macos-backdoor-launchb-calisto-dir-ioc
title: Calisto macOS 后门检测与 IOC：~/.calisto（KC.zip/cred.dat/CR.zip/network.dat）、/Library/LaunchAgents/com.<AV厂商>.Mac-Internet-Security-X9-Installer.plist、launchb.app、TCC.db Accessibility 写入与 40.87.56[.]192 C2
type: scenario
domain: defense
path: defense/detection
technique: calisto-macos-backdoor-detection-ioc
tags:
- macos
- detection
- ioc
- malware
- backdoor
- launchagent
- tcc
- threat-hunting
- calisto
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1452
  verified_at: '2026-12-21T03:53:54+08:00'
  notes: 已对照原文与全部 19 张图核对：~/.calisto 目录、LaunchAgent plist、launchb.app、TCC.db 写入、远程访问/root 命令、C2 端口与样本哈希均与图文一致；按匿名化规则厂商名改占位 <AV厂商>，C2 IP/URL 去活为 40.87.56[.]192 / hxxp，样本哈希保留。
url: /docs/defense/detection/defense-detection-calisto-macos-backdoor-launchb-calisto-dir-ioc/
draft: false
kb_aliases:
- Calisto 木马检测
- Calisto 后门 IOC
- com.<AV厂商>.Mac-Internet-Security-X9-Installer.plist
- launchb.app
- ~/.calisto
- Proto 恶意软件家族
---

## 一句话结论

Calisto 是 2016 年出现、与 Backdoor.OSX.Proton 同源（样本含 com.proton.calisto.plist）的 macOS 后门：以仿冒某杀毒软件厂商的未签名 DMG（<AV厂商>_v9.0.3_websetup.dmg，MD5 d7ac1b8113c94567be4a26d214964119）投递；运行时在 ~/.calisto 隐藏目录收集 Keychain（KC.zip）、登录口令（cred.dat）、Chrome 的 Login Data/Cookies/Bookmarks/History（CR.zip）与 ifconfig 网络信息（network.dat），把自身复制到 /System/Library/CoreServices/launchb.app 并写 /Library/LaunchAgents/com.<AV厂商>.Mac-Internet-Security-X9-Installer.plist（KeepAlive+RunAtLoad）持久化，写 TCC.db 加 Accessibility、用 systemsetup/ARDAgent/dsenableroot 开远程访问与 root，最后打包上传 hxxp://40.87.56[.]192/calisto/upload.php?username=（Mach-O MD5 2f38b201f6b368d587323a1bec516e5d）。检测抓手是这些路径、plist 字段、TCC.db 写入、命令行日志、C2 与样本哈希。

## 原理

- **家族与时间线**：2016-08-02 首次提交 VirusTotal（2016 年应是开发时间），到 2018-05-22 检出率仍仅 2/59；样本含 `com.proton.calisto.plist`，与 Backdoor.OSX.Proton 家族同源（同样伪装知名反病毒软件、同样窃取 Keychain 等个人数据），推测为同一作者、Calisto 可能是 Proton 的第一版或原型。
- **投递伪装**：未签名 DMG 伪装成某杀毒软件厂商 Mac Internet Security X9（v9）；假许可协议；系统授权弹窗「<AV厂商> Antivirus wants to make changes. Type your password to allow this.」骗管理员密码；之后显示「Installation failed」假错误，把用户引向官网正版，后台静默运行（原文未证实传播渠道）。
- **SIP 是分水岭**：SIP 开启时 Calisto 活动受限，修改系统文件出错（写 TCC.db 报 `attempt to write a readonly database`）会违反其运作逻辑、导致木马停止；SIP 关闭时执行完整动作：复制自身到 /System/Library/、写 LaunchAgents 自启、卸载 DMG、加无障碍服务、收集额外信息、开远程访问、上传 C2。
- **数据收集目录 ~/.calisto**：KC.zip（`zip -r ~/.calisto/KC.zip ~/Library/Keychains/ /Library/Keychains/`，Keychain 的加密密钥就是用户登录密码）、cred.dat（从登录密码窗口提取的数据，即骗到的用户名/口令）、CR.zip（`zip ~/.calisto/CR.zip ~/Library/Application Support/Google/Chrome/Default/{Login Data,Cookies,Bookmarks,History}`）、network.dat（`ifconfig > ~/.calisto/network.dat`），以及 overall 的 calisto.zip。
- **持久化**：`/Library/LaunchAgents/com.<AV厂商>.Mac-Internet-Security-X9-Installer.plist`：`KeepAlive=YES`、`RunAtLoad=YES`、`Label=com.<AV厂商>.Mac-Internet-Security-X9-Installer`、`ProgramArguments=[/System/Library/CoreServices/launchb.app/Contents/MacOS/launchb]`（原文截图 4 个键）。
- **权限与远程访问**：`sudo sqlite3 '/Library/Application Support/com.apple.TCC/TCC.db' "INSERT OR REPLACE INTO access VALUES('kTCCServiceAccessibility','com.<AV厂商>.Mac-Internet-Security-X9-Installer',0,1,1,NULL,NULL)"`（Security & Privacy → Accessibility 出现 launchb.app）；`systemsetup -setremotelogin on`、`ARDAgent … kickstart -activate …`、`dscl … naprivs '0'`、`defaults write … RemoteManagement ARD_AllLocalUsers -boolean YES` / `ARD_AllLocalUsersPrivs -integer 1073742079`、`dsenableroot -p <用户密码> -r aGNOStIC7890!!!`、`systemsetup -setcomputersleep Never`。
- **C2**：`hxxp://40.87.56[.]192/calisto/upload.php?username=`（字符串里带 NSUserName / NSUserPassword / CLUploadID）与 `hxxp://40.87.56[.]192/calisto/listenyee.php`；原文分析时服务器已下线（Wireshark 只见 10.63.111.111→40.87.56[.]192:80 的 SYN 重传）。
- **未启用的静态功能**：kext 备份/替换（kextunload AppleUSBTopCase/AppleUSBMultitouch/IOUSBFamily/IOUSBMassStorageClass/IOUSBMassStorageDriver，`cp -f … /Library/iTunes/1..5.mp3` 藏匿后再换回 kextload）；删除用户目录（`sudo rm -rf /Users/$USER/{Downloads,Documents,Desktop,Pictures,Music,Movies}` 及 `/Library/.cid` 等）；自毁 `sudo rm -rf ~/.Trash/* && sudo rm -rf /`。

## 触发条件

（检测/狩猎适用条件）

- 有 macOS 终端遥测（文件、进程、launchd、TCC 事件）或可对样本/镜像做静态分析。
- 能读取 /Library/LaunchAgents、/Library/Application Support/com.apple.TCC/TCC.db、/Library/Preferences/com.apple.RemoteManagement、~/.calisto、/System/Library/CoreServices 等位置。
- 有出站流量日志可匹配 40.87.56[.]192 与 /calisto/ 路径。
- 样本/主机处于授权分析或应急响应范围；不要在生产主机运行样本。

## 利用步骤

（检测与排查步骤）

1. **文件**：查 `~/.calisto/`（calisto.zip、cred.dat、KC.zip、network.dat）、`/System/Library/CoreServices/launchb.app`、`/Library/LaunchAgents/com.<AV厂商>.Mac-Internet-Security-X9-Installer.plist`；`~/Downloads/<AV厂商>_v9.0.3_websetup.dmg`（安装后会被卸载并删除）。
2. **launchd**：`ls -la /Library/LaunchAgents/`，`launchctl list | grep -i <AV厂商>`，读 plist 的 KeepAlive/RunAtLoad/ProgramArguments/Label。
3. **TCC**：查 TCC.db access 表是否存在 `kTCCServiceAccessibility` + client `com.<AV厂商>.Mac-Internet-Security-X9-Installer`；系统设置 Accessibility 列表是否出现 launchb.app。
4. **远程访问与 root**：`systemsetup -getremotelogin`，`defaults read /Library/Preferences/com.apple.RemoteManagement`（ARD_AllLocalUsers / ARD_AllLocalUsersPrivs），`dscl . -read /Users/<user> naprivs`，检查 root 是否被启用/改密。
5. **命令行日志**：`xpcproxy com.<AV厂商>.Mac-Internet-Security-X9-Installer.<pid>`；`/bin/bash -c echo <密码> | sudo -S zip -r ~/.calisto/KC.zip …`；`sqlite3 … TCC.db INSERT OR REPLACE … kTCCServiceAccessibility`；`sudo -S diskutil unmount "/Volumes/Mac Internet Security X9" && rm -rf ~/Downloads/<AV厂商>_v9.0.3_websetup.dmg`；`kextstat`；`dsenableroot`。
6. **网络**：`40.87.56[.]192:80`、`/calisto/upload.php?username=`、`/calisto/listenyee.php`。
7. **样本哈希**：按下方 IOC 比对 DMG 与 Mach-O。

## PoC

IOC（原文）：

```text
# 哈希
<AV厂商>_v9.0.3_websetup.dmg (DMG)  MD5    d7ac1b8113c94567be4a26d214964119
                                  SHA1   55800dc173d80a8a4ab7685b0a4f212900778fa0
                                  SHA256 0ec3b65534ef09f83b3f43d93b015a7a2cc2534c5f7f251400c5227fd1cabad9
Mach-O executable                 MD5    2f38b201f6b368d587323a1bec516e5d

# 文件 / 目录
~/.calisto/calisto.zip
~/.calisto/cred.dat
~/.calisto/KC.zip
~/.calisto/network.dat
/System/Library/CoreServices/launchb.app/Contents/MacOS/launchb
/Library/LaunchAgents/com.<AV厂商>.Mac-Internet-Security-X9-Installer.plist
~/Downloads/<AV厂商>_v9.0.3_websetup.dmg   (安装后卸载 DMG 卷并删除)

# 网络
hxxp://40.87.56[.]192/calisto/upload.php?username=
hxxp://40.87.56[.]192/calisto/listenyee.php

# 字符串
NSUserName / NSUserPassword / CLUploadID
com.proton.calisto.plist
```

```text
# 关键检测特征
LaunchAgent: Label=com.<AV厂商>.Mac-Internet-Security-X9-Installer ; KeepAlive=YES ; RunAtLoad=YES
             ProgramArguments = /System/Library/CoreServices/launchb.app/Contents/MacOS/launchb
TCC.db:      INSERT OR REPLACE INTO access VALUES('kTCCServiceAccessibility',
             'com.<AV厂商>.Mac-Internet-Security-X9-Installer',0,1,1,NULL,NULL)
命令:        echo <密码> | sudo -S zip -r ~/.calisto/KC.zip ~/Library/Keychains/ /Library/Keychains/
             zip ~/.calisto/CR.zip ~/Library/Application Support/Google/Chrome/Default/{Login Data,Cookies,Bookmarks,History}
             ifconfig > ~/.calisto/network.dat
             sudo -S diskutil unmount "/Volumes/Mac Internet Security X9" && rm -rf ~/Downloads/<AV厂商>_v9.0.3_websetup.dmg
```

## 变体与关联

- **本样本各手法单卡**：[[pentest-initial-access-macos-fake-intego-antivirus-dmg-password-prompt]]、[[pentest-privilege-escalation-macos-tcc-db-direct-write-accessibility-grant]]、[[pentest-persistence-macos-remote-login-ard-screen-sharing-dsenableroot]]、[[pentest-persistence-macos-system-launchagent-keepalive-launchb]]。
- **其它 macOS 后门检测**：[[defense-detection-cointicker-evilosx-eggshell-macos-backdoor-ioc]]、[[defense-detection-hzrat-macos-c2-traffic-protocol]]、[[defense-detection-macos-adware-mitmproxy-ca-inject-ioc]]。
- **变体**：同族 Proton 后门同样伪装杀毒软件并窃取 Keychain；IOC 会随样本变化，检测应以「~/.calisto 隐藏目录 + KeepAlive/RunAtLoad plist 指向 /System/Library/CoreServices + TCC.db Accessibility 写入 + ARD/root 配置」等行为为主。
- **边界**：SIP 开启时后续动作被阻断（TCC.db 报 readonly database、木马停止），检测需结合 SIP 状态；C2 已下线时网络侧无告警，应以主机侧为主。

## 检测与防御

- **终端**：监控 /Library/LaunchAgents 新增 plist（KeepAlive/RunAtLoad 指向 /System/Library/CoreServices）、/System/Library/CoreServices 下陌生 app、~/.calisto 隐藏目录、TCC.db 写入与 Accessibility 列表变化、dsenableroot/systemsetup/ARDAgent 调用；对 `sudo -S` 管道配 `zip ~/Library/Keychains`、`sqlite3 … TCC.db` 的命令行告警。
- **网络**：封禁 40.87.56[.]192，监控 /calisto/upload.php、/calisto/listenyee.php 路径。
- **加固**：保持 SIP 开启、只运行签名/公证软件、不关闭 Gatekeeper、持续更新系统、部署 AV/EDR（原文建议）。
- **处置**：删除 ~/.calisto、launchb.app 与 LaunchAgent plist；关闭 Remote Login/ARD、重置 root 与用户口令；重置 Keychain 保存的密码/token 与 Chrome 保存的凭据/Cookie。
