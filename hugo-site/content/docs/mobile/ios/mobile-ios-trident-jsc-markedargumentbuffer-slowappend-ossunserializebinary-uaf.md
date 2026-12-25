---
id: mobile-ios-trident-jsc-markedargumentbuffer-slowappend-ossunserializebinary-uaf
title: iOS 9.3.4 Trident 三漏洞链：JavaScriptCore MarkedArgumentBuffer slowAppend 经 defineProperties 触发 → 任意读写与代码执行；OSUnserializeBinary 不校验 OSNumber 长度泄露内核栈 + 构造 OSString 触发内核 UAF → 内核读写
type: scenario
domain: mobile
path: mobile/ios
technique: ios-trident-jsc-markedargumentbuffer-ossunserializebinary-kernel-uaf
tags:
- ios
- safari
- javascriptcore
- webkit
- xnu
- uaf
- kernel
- jailbreak
- exploit-chain
cve:
- CVE-2016-4657
- CVE-2016-4655
- CVE-2016-4656
severity: critical
confidence: medium
affected_versions: iOS 9.3.4（原文小节）
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1533
  verified_at: '2026-12-22T14:01:47+08:00'
  notes: 已对照原文核对：Trident 三漏洞链（JSC MarkedArgumentBuffer slowAppend 经 defineProperties 触发 CVE-2016-4657；OSUnserializeBinary 不校验 OSNumber 长度 CVE-2016-4655 + 构造 OSString UAF CVE-2016-4656）与原文一致，affected_versions 取自原文小节标题 iOS 9.3.4，作者/团队/handle/演示链接未入卡；原文外链图片未下载，依据正文核对
url: /docs/mobile/ios/mobile-ios-trident-jsc-markedargumentbuffer-slowappend-ossunserializebinary-uaf/
draft: false
kb_aliases:
- Trident 漏洞链
- PEGASUS/Trident 链
- CVE-2016-4657
- CVE-2016-4655
- CVE-2016-4656
- MarkedArgumentBuffer slowAppend
- defineProperties 属性序列
- OSUnserializeBinary
- OSNumber 长度泄露
- OSString UAF
- 重启后持久化越狱
---

## 一句话结论

iOS 9.3.4 的 Trident（PEGASUS）三漏洞链：Safari 访问恶意网页即可经 JavaScriptCore 的 `MarkedArgumentBuffer::slowAppend()` 缺陷（在静态 `defineProperties()` 中构造 MarkedArgumentBuffer 时触发，CVE-2016-4657）取得读写与代码执行；内核侧 `OSUnserializeBinary()` 不校验序列化 `OSNumber` 的长度（CVE-2016-4655），可用 `io_registry_entry_get_property_bytes()` 泄露内核栈信息，构造序列化 `OSString` 对象则触发内核 UAF（CVE-2016-4656）取得内核内存读写；且利用 JavaScriptCore 漏洞可在重启后保持（untethered 越狱）。

## 原理

- **三个漏洞（原文）**：
  - CVE-2016-4657：访问精心构造的网站可导致任意代码执行（Safari/JavaScriptCore）。
  - CVE-2016-4655：应用可能泄露内核内存。
  - CVE-2016-4656：应用可能以内核权限执行任意代码。
- **Safari/JavaScriptCore 阶段**：漏洞在 JavaScriptCore 库 `MarkedArgumentBuffer` 的 `slowAppend()` 方法中，可通过在静态 `defineProperties()` 方法里使用 `MarkedArgumentBuffer` 触发——向 `defineProperties()` 传入特制顺序的属性序列即可触发，随后获得读写与代码执行能力。
- **XNU 内核阶段（信息泄露）**：漏洞在 `OSUnserializeBinary()` 方法中，该方法用于反序列化来自用户态输入的数据；由于 `OSUnserializeBinary()` 不检查序列化 `OSNumber` 的长度，攻击者可用 `io_registry_entry_get_property_bytes()` 泄露内核栈信息。
- **XNU 内核阶段（UAF → 内核读写）**：用构造的序列化 `OSString` 对象触发内核中的 UAF 漏洞，进而获得内核内存读写能力。
- **持久化**：利用 JavaScriptCore 漏洞，该链可在重启后保持（原文称 untethered jailbreak）。
- **为什么成立**：JavaScriptCore 的 `MarkedArgumentBuffer` 在慢速追加路径上对来自脚本可控属性序列的处理存在缺陷，属性序列可由脚本控制，从而在 Safari 进程内拿到读写与代码执行；内核 `OSUnserializeBinary()` 信任用户态序列化数据中的长度字段与对象类型，长度不校验导致越界读取泄露栈信息，对象生命周期处理缺陷导致释放后被再次使用（UAF）。

## 触发条件

- 目标为 iOS 9.3.4（原文小节）设备，未打对应补丁。
- 受害者用 Safari 访问攻击者精心构造的网页（CVE-2016-4657 的入口）。
- CVE-2016-4657、CVE-2016-4655、CVE-2016-4656 均未修复。
- 原文未给出完整利用代码/偏移。

## 利用步骤

1. 诱导受害者用 Safari 访问恶意网页。
2. 通过 JavaScriptCore `MarkedArgumentBuffer::slowAppend()` 缺陷（在 `defineProperties()` 中构造 MarkedArgumentBuffer，传入特制顺序的属性序列）触发 CVE-2016-4657，取得 Safari 内读写与代码执行。
3. 利用 `OSUnserializeBinary()` 不校验 `OSNumber` 长度（CVE-2016-4655），通过 `io_registry_entry_get_property_bytes()` 泄露内核栈信息。
4. 构造序列化 `OSString` 对象触发内核 UAF（CVE-2016-4656），取得内核内存读写。
5. 利用 JavaScriptCore 漏洞实现重启后持久化（untethered jailbreak）。

## PoC

无 PoC：原文为漏洞汇总报告，只给出链的逻辑描述与漏洞定位，未提供利用代码或样本。

## 变体与关联

- 同报告内 iOS 10.1.1 的越狱链：[[mobile-ios-mach-portal-chain-launchd-port-replace-powerd-task-port-tfp0]]
- iOS 内核读写链（tfp0）：[[mobile-ios-voucher-swap-mach-voucher-refcount-uaf-tfp0]]
- 关联 CVE：CVE-2016-4657、CVE-2016-4655、CVE-2016-4656。
- 边界：修复后的 iOS 版本不适用；原文未提供 PoC/偏移。

## 检测与防御

- 防御：及时升级 iOS 修复版本（原文提醒大量设备停留在旧版）；不要用 Safari 访问不可信链接。
- 检测：越狱与重启后持久化痕迹；Safari 进程异常崩溃与内核内存访问异常。
- 原文建议：升级设备、警惕潜在威胁。
