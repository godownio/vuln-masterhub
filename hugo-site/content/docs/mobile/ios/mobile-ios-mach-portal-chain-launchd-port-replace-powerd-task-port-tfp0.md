---
id: mobile-ios-mach-portal-chain-launchd-port-replace-powerd-task-port-tfp0
title: iOS Mach_portal 越狱链（10.1.1）：CVE-2016-7637 替换 launchd 的 com.apple.iohideventsystem send right → CVE-2016-7661 崩溃 powerd 使其把 task port 发给攻击者 → host_priv → set_dp_control_port UAF 拿内核 task port
type: scenario
domain: mobile
path: mobile/ios
technique: ios-mach-portal-launchd-port-replace-powerd-task-port-tfp0
tags:
- ios
- xnu
- mach-port
- uaf
- jailbreak
- kernel
- tfp0
- powerd
- launchd
- exploit-chain
- sandbox
cve:
- CVE-2016-7637
- CVE-2016-7661
- CVE-2016-7644
severity: critical
confidence: medium
affected_versions: iOS 10.1.1（原文小节；原文另述越狱覆盖 iOS 10.0.*/10.1.*）
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1533
  verified_at: '2026-12-22T14:01:42+08:00'
  notes: 已对照原文核对：三漏洞链（CVE-2016-7637 launchd 端口替换 → CVE-2016-7661 powerd task port → host_priv → CVE-2016-7644 set_dp_control_port UAF → 内核 task port）与原文一致，affected_versions 取自原文小节标题 iOS 10.1.1 及越狱版本表述，作者/团队/handle/演示链接未入卡；原文外链图片未下载，依据正文核对
url: /docs/mobile/ios/mobile-ios-mach-portal-chain-launchd-port-replace-powerd-task-port-tfp0/
draft: false
kb_aliases:
- Mach_portal 越狱链
- mach_portal
- iOS 10.1.1 越狱链
- launchd 端口替换
- com.apple.iohideventsystem 劫持
- powerd task port
- set_dp_control_port UAF
- host_priv 端口
- 内核 task port
---

## 一句话结论

iOS 10.1.1 的 Mach_portal 越狱链由三个漏洞串联：先用 CVE-2016-7637 把 launchd 对 `com.apple.iohideventsystem` 的 send right 替换成攻击者自己持有 receive right 的端口，再用 CVE-2016-7661 崩溃以 root 运行的 powerd，使其重启时把自身 task port 发给该服务（即发给攻击者），借 powerd 的 task port 取得 host_priv 端口，最后用 host_priv 触发 XNU 中 set_dp_control_port 释放端口引用未加锁导致的 UAF（CVE-2016-7644），拿到内核 task port，用 mach_vm_read()/mach_vm_write() 读写内核内存。

## 原理

- **三个漏洞（原文）**：
  - CVE-2016-7637：iOS/macOS 内核 Mach 端口名 uref 处理有缺陷，可在其它进程里替换特权端口名（privileged port name replacement）。
  - CVE-2016-7661：macOS/iOS 的 powerd 中存在任意端口替换。
  - CVE-2016-7644：XNU 内核在 set_dp_control_port 释放端口引用时未加锁，导致 UAF。
- **第一步（替换 launchd 的 send right）**：攻击者先用 CVE-2016-7637 把 launchd 指向 `com.apple.iohideventsystem` 的 send right 换成指向攻击者自有端口的 send right；攻击者同时持有该端口的 receive right。
- **第二步（骗到 powerd 的 task port）**：用 CVE-2016-7661 崩溃以 root 运行的 powerd 守护进程；由于守护进程机制，powerd 会自动重启，而它的启动流程会查找 `com.apple.iohideventsystem` 这个 Mach 服务并把自身的 task port 发给该服务——由于该端口的 receive right 在攻击者手里，powerd 实际上把 task port 发给了攻击者。
- **第三步（host_priv → 内核 UAF → 内核 task port）**：用 powerd 的 task port 取得 host_priv 端口；用 host_priv 触发 XNU 的 UAF（CVE-2016-7644）：内核在 set_dp_control_port 释放端口引用时忘记加锁，攻击者由此拿到内核 task port 的 send right。
- **第四步（内核读写）**：拿到内核 task port 后，用 XNU 提供的 mach_vm_read() 与 mach_vm_write() 读写/修改内核内存。
- **越狱落地**：原文称在该链基础上补充了 KPP 绕过、内核 patch 与越狱商店安装，发布了面向 arm64 设备的 iOS 10.0.*/10.1.* 越狱。
- **为什么成立**：powerd 作为 root 守护进程重启时按服务名查找 `com.apple.iohideventsystem` 并把自身 task port 交给「服务名对应的端口」，并不校验端口归属；攻击者通过替换端口名（send right）让服务名落到自己持有 receive right 的端口上，就借 powerd 的高权限拿到了 host_priv，再用 host_priv 触发内核 UAF 升到内核态。

## 触发条件

- 目标为 iOS 10.1.1（原文小节；越狱版本覆盖 iOS 10.0.*/10.1.*），arm64。
- 攻击者已能在设备上以沙箱内用户态代码执行（链的起点是替换 launchd 的端口名）。
- CVE-2016-7637、CVE-2016-7661、CVE-2016-7644 均未修复。
- 原文未给出完整利用代码/偏移，实际复现还需端口与内存布局细节。

## 利用步骤

1. 用 CVE-2016-7637 在 launchd 中把 `com.apple.iohideventsystem` 的 send right 替换为攻击者端口的 send right（攻击者持有该端口 receive right）。
2. 用 CVE-2016-7661 崩溃 powerd；powerd 自动重启并查找 `com.apple.iohideventsystem`，把自身 task port 发给攻击者端口。
3. 通过 powerd 的 task port 获取 host_priv 端口。
4. 用 host_priv 触发 set_dp_control_port 的未加锁 UAF（CVE-2016-7644），取得内核 task port 的 send right。
5. 用 mach_vm_read()/mach_vm_write() 读写内核内存（越狱侧再叠加 KPP 绕过、内核 patch 与越狱商店安装）。

## PoC

无 PoC：原文为漏洞汇总报告，只给出链的逻辑描述，未提供利用代码、偏移或样本。

## 变体与关联

- 同类 iOS 内核读写（tfp0）链：[[mobile-ios-voucher-swap-mach-voucher-refcount-uaf-tfp0]]（iOS 12 voucher 引用计数 UAF → fake port → tfp0）。
- 同年 iOS 9.3.4 的 Safari→内核链：[[mobile-ios-trident-jsc-markedargumentbuffer-slowappend-ossunserializebinary-uaf]]
- 关联 CVE：CVE-2016-7637、CVE-2016-7661、CVE-2016-7644（原文给出的链）。
- 边界：漏洞修复后的 iOS 版本不适用；原文未给出利用细节，复现需自行补齐端口/内存布局。

## 检测与防御

- 防御：及时升级到修复版本。原文引用的统计称 2016 年 12 月仅约 3.28% 设备在最新 iOS 10.2，约 96.72% 设备当时可被该链利用。
- 检测：设备是否被越狱（越狱商店/越狱应用、KPP 绕过与内核 patch 痕迹）；异常 Mach 端口名替换行为。
- 原文建议：升级设备、警惕潜在威胁。
