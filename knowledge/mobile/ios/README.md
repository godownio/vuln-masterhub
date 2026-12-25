# iOS

## 这层是什么

iOS 应用与逆向：Mach-O、IPA、越狱、Hook、动态分析与漏洞。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [iOS 12 kernelcache 指针高位标签解码：重定位与 PAC 签名信息藏在指针未用高位，搜索 PACIA 定位重定位处理代码后还原偏移并注释签名方式](mobile-ios-kernelcache-ios12-tagged-pointer-pac-decode.md) | verified | low | 2026-12-20 |
| [iOS 12 voucher_swap：task_swap_mach_voucher 引用计数 UAF 经 OOL 端口堆喷与 fake port 获取 tfp0 内核读写](mobile-ios-voucher-swap-mach-voucher-refcount-uaf-tfp0.md) | verified | medium | 2026-11-18 |
| [iOS 9.3.4 Trident 三漏洞链：JavaScriptCore MarkedArgumentBuffer slowAppend 经 defineProperties 触发 → 任意读写与代码执行；OSUnserializeBinary 不校验 OSNumber 长度泄露内核栈 + 构造 OSString 触发内核 UAF → 内核读写](mobile-ios-trident-jsc-markedargumentbuffer-slowappend-ossunserializebinary-uaf.md) | verified | medium | 2026-12-22 |
| [iOS App 抓包遇 SSL Pinning（Burp 报 unknown ca）：越狱设备装 SSL Killswitch 2 并打开 Disable Certificate Validation 绕过证书校验](mobile-ios-ssl-pinning-sslkillswitch2-disable-cert-validation.md) | verified | high | 2026-12-18 |
| [iOS App 用 CFNetworkCopySystemProxySettings/getProxyStatus 检测系统代理导致抓包无流量：IDA 定位后 Hook 返回 NO 绕过](mobile-ios-proxy-detection-getproxystatus-hook-bypass.md) | verified | high | 2026-12-14 |
| [iOS App 解压路径穿越（ZipperDown）：SSZipArchive/ZipArchive 未过滤 ../ 条目，中间人替换下载 zip 后覆盖容器内 hotpatch JS 脚本 → 加载执行代码](mobile-ios-zip-extract-path-traversal-hotpatch-js-overwrite.md) | verified | medium | 2026-12-21 |
| [iOS Mach_portal 越狱链（10.1.1）：CVE-2016-7637 替换 launchd 的 com.apple.iohideventsystem send right → CVE-2016-7661 崩溃 powerd 使其把 task port 发给攻击者 → host_priv → set_dp_control_port UAF 拿内核 task port](mobile-ios-mach-portal-chain-launchd-port-replace-powerd-task-port-tfp0.md) | verified | medium | 2026-12-22 |
| [iOS 内核漏洞 PoC 跨设备适配：joker 转储符号 + lzssdec 解密 kernelcache，IDA 按语义特征与已知符号相对偏移定位 ksymbol/gadget 地址](mobile-ios-kernelcache-ksymbol-locate-joker-lzssdec-ida.md) | verified | medium | 2026-12-15 |
| [iOS 内购/高级功能解锁：dumpdecrypted + class-dump + cycript 定位校验方法，lldb 改 r0 确认后 Theos tweak hook isPurchased 恒返回 1](mobile-ios-iap-purchased-getter-tweak-hook-unlock.md) | verified | medium | 2026-12-22 |
| [iOS 抓包代理脚本注入篡改 API 响应：按 URL 改写 JSON 字段解锁客户端功能限制/去广告](mobile-ios-proxy-script-response-tamper-feature-unlock.md) | verified | medium | 2026-11-11 |
| [iOS 持久化：用恶意 AddressBook.sqlitedb 覆盖通讯录库，VIEW 劫持 + fts3_tokenizer 覆盖 simple tokenizer + FTS3 实例化触发，重启后查询即代码执行（CVE-2019-8600/8598/8602/8577）](mobile-ios-addressbook-sqlitedb-replace-persistence-fts3-tokenizer.md) | verified | medium | 2026-12-15 |
| [iOS 自定义 URL Scheme 的 url 参数未校验：openURL 路由在 App WebView 加载外部页面，页面经 window.webkit.messageHandlers 调 JS Bridge 取 token 外带](mobile-ios-url-scheme-openurl-webview-jsbridge-token-theft.md) | verified | high | 2026-12-14 |
| [iOS/macOS 伴侣应用 URL scheme 服务调用伪造：https 通用链接包装 homeassistant://call_service，点链接即可解除警报或关机](mobile-ios-url-scheme-universal-link-service-csrf.md) | verified | high | 2026-11-11 |
| [iPhone iMessage 零点击攻击面：bp 字段 NSKeyedArchiver 反序列化与 NSSecureCoding 允许类子类链（SpringBoard 无沙箱）](mobile-ios-imessage-bp-nskeyedunarchiver-zero-click-attack-surface.md) | verified | medium | 2026-12-15 |
| [iPhone Visual Voicemail 零点击攻击面：特制 VVM SMS 改写 IMAP 服务器 + NAMESPACE 错误处理 UAF（CVE-2019-8613）](mobile-ios-visual-voicemail-sms-imap-server-redirect-cve-2019-8613.md) | verified | medium | 2026-12-15 |
| [iPhone 原生邮件客户端 MIME 类型拼接方法名 decode<MIME> 动态调用未预期选择器致内存破坏（CVE-2019-8626）](mobile-ios-mail-mime-type-decode-selector-injection.md) | verified | low | 2026-12-15 |
| [Musicloud v1.6 iOS Wi-Fi 传输服务 /download.script 的 cur-folder 参数路径穿越：任意文件打包进 MusicPlayerArchive.zip 后下载（CVE-2019-8389）](mobile-ios-musicloud-wifi-transfer-http-cur-folder-traversal-file-read-cve-2019-8389.md) | verified | high | 2026-12-17 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
