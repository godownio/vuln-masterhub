---
id: mobile-ios-imessage-bp-nskeyedunarchiver-zero-click-attack-surface
title: iPhone iMessage 零点击攻击面：bp 字段 NSKeyedArchiver 反序列化与 NSSecureCoding 允许类子类链（SpringBoard 无沙箱）
type: scenario
domain: mobile
path: mobile/ios
technique: ios-imessage-bp-nskeyedunarchiver-attack-surface
tags:
- ios
- imessage
- nskeyedarchiver
- nskeyedunarchiver
- nscoding
- deserialization
- zero-click
- attack-surface
- springboard
cve:
- CVE-2019-8624
- CVE-2019-8663
- CVE-2019-8661
- CVE-2019-8646
- CVE-2019-8647
- CVE-2019-8662
- CVE-2019-8641
- CVE-2019-8660
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-15'
verification:
  verified_by: V1280
  verified_at: '2026-12-15T01:45:47+08:00'
  notes: 已对照原文核对：iMessage 二进制 plist 字段 t/x/bid/bp/ati/p、bp 在 SpringBoard（无沙箱）零点击反序列化、ati 在 imagent 解码、MobileSMS 需单击、NSSecureCoding 启用/未启用 API 对比、允许类任意深度子类与 initWithCoder 展开、SpringBoard 允许类 NSDictionary/NSString/NSData/NSNumber/NSURL/NSUUID/NSValue、CVE-2019-8663/8661/8646/8647/8660/8624/8641/8662 根因描述与原文一致；原文未给受影响版本未设 affected_versions；无 sources 字段；未验证点：原文未公布 exploit；CVE-2019-8661 原文注明仅影响 Mac，卡片原理段已注明，但一句话结论把它并入 iMessage 发现列表略宽
url: /docs/mobile/ios/mobile-ios-imessage-bp-nskeyedunarchiver-zero-click-attack-surface/
draft: false
kb_aliases:
- iMessage 反序列化
- iMessage bp 字段
- NSKeyedUnarchiver 攻击面
- NSKeyedArchiver 反序列化
- NSSecureCoding 绕过
- SpringBoard 反序列化
- iMessage 零点击
---

## 一句话结论

iMessage 消息是二进制 plist，其中 `bp`（Balloon plugin data）字段承载 NSKeyedArchiver 序列化数据，`SpringBoard` 在生成通知预览时无需用户交互就对其调用 NSKeyedUnarchiver（且 SpringBoard 在 iOS 上无沙箱），`ati` 字段也在 `imagent` 中零交互解码；允许类为 NSDictionary/NSString/NSData/NSNumber/NSURL/NSUUID/NSValue 及**任意深度的子类**，沿 `initWithCoder:` 与子类重写方法展开后攻击面极大——Project Zero 借此在 iMessage 中发现 CVE-2019-8663、CVE-2019-8661、CVE-2019-8646、CVE-2019-8647、CVE-2019-8660 等多个内存破坏漏洞。

## 原理

- **消息格式**：iMessage 是二进制 plist，字段包括 `t`（纯文本）、`x`（XML）、`bid`（plugin 的 Balloon identifier）、`bp`（plugin data）、`ati`（attribution info）、`p`（participants）。`bp`/`ati` 含以 `NSKeyedArchiver` 序列化的二进制数据，且可选 gzip 压缩（可用 `[NSData _FTOptionallyDecompressData]` 解压）。
- **零点击入口**：`bp` 字段在 SpringBoard 生成通知时被反序列化（零点击，SpringBoard 无沙箱）；MobileSMS 也会反序列化但要点击一次；`ati` 在 `imagent` 进程解码，同样不需要用户交互（解码更严格）。
- **NSKeyedArchiver 格式**：plist 中每个对象有 `$class`（CF$UID 引用）、`$classes`/`$classname` 描述类，字段值可为嵌入对象；解码器为每个类调用 `[Class initWithCoder:]`。如 NSURL 的 `NS.base`/`NS.relative` 指向字符串对象，构造出 `NSURL initWithString:relativeToURL:`。
- **NSSecureCoding 的边界**：实现 `initWithCoder:` 的类须实现 `requiresSecureCoding` 才能在安全编码上下文反序列化；反序列化调用必须给出允许类列表（`decodeObjectOfClass:forKey:`）。默认启用 NSSecureCoding 的 API 是 `initForReadingFromData:` / `unarchivedObjectOfClasses:fromData:error:`；**不启用**的是 `initWithData:` / `unarchiveObjectWithData:error:` / `initForReadingWithData:`（名称相近，易误用）。
- **为什么允许类列表不等于攻击面**：允许类包含任意继承级别的子类；允许类的 `initWithCoder:` 会再解码其它类（如 NSURL 解码 NSString、NSData，NSData 可被当作 bookmark 解析）；子类重写（override）被父类 `initWithCoder:` 调用的方法也进入攻击面；应用导入的框架里的允许类子类同样可被反序列化（如导入 UserNotifications 会带来 `UNSecurityScopedURL`、`UNLocalizedString` 等）。示例：允许 `@[NSURL]` 解码一个 URL，实际攻击面扩到 `[NSData initWithCoder:]`、`[NSString initWithCoder:]` 及其子类 `_NSDispatchData`、`__NSLocalizedString`、`NSLocalizableString`、`UNLocalizedString`，并进一步指数级扩张。
- **SpringBoard 的允许类**：NSDictionary、NSString、NSData、NSNumber、NSURL、NSUUID、NSValue，以及这些类的任意子类。Project Zero 审查这些类及其子类的 `initWithCoder:` 后发现多个漏洞：
  - `SGBigUTF8String`（NSString 子类，CVE-2019-8663）：反序列化字节数组后按 null 结尾 UTF-8 字符串处理，可能无 null → 越界读生成字符串。
  - `[NSURL initWithCoder:]` bookmark 分支（CVE-2019-8661，仅 Mac）：可反序列化 NSData 当 bookmark，`alis` 旧格式由 CarbonCore 用 `strcat` 等不安全字符串函数处理 → 堆破坏。
  - `_NSDataFileBackedFuture`（NSData 子类，CVE-2019-8646）：延迟加载文件，反序列化的 length 与最终文件长度不一致 → 违反 NSData 的长度保证，导致内存破坏。
  - `_PFArray`（NSArray 子类，CVE-2019-8647）：`initWithCoder:` 走 `[_PFArray initWithObjects:count:]`，该方法假定对象都有引用，反序列化时可构造含已释放对象的数组（UAF）。
  - `NSKnownKeysDictionary1` + `NSKnownKeysMappingStrategy1`（NSDictionary 子类，CVE-2019-8660）：keys 数组反序列化后检查数量，但若 keys 是 NSKnownKeysDictionary1 的另一个实例，可在检查前使用该实例 → 整数溢出导致内存破坏。
  - Digital Touch 扩展（CVE-2019-8624）：自定义 protobuf 编码，复制前字节数组长度检查错误 → 越界读（很可能无法利用）。
  - CVE-2019-8641（原文未披露细节）：`initWithCoder:` 生命周期问题；另有 NSKeyedUnarchiver 循环引用处理：临时字典存 `alloc` 结果不 retain，若 `initWithCoder:` 释放该对象则可留下悬空引用。
  - 扩展路径：支持预览的扩展会被 SpringBoard 在扩展进程调用 `previewSummary`（无交互）；某些 iOS 版本（如 12.1.2 测试）还会无交互调用 `initWithPluginPayload` 处理整个输入。

## 触发条件

- 攻击者能向目标 iPhone 发送 iMessage（Apple ID 邮箱或手机号）。
- 目标设备接收消息后，SpringBoard 对 `bp` 字段做 NSKeyedUnarchiver 反序列化（或 imagent 解码 `ati`）。
- 允许类或其子类中存在可利用的 `initWithCoder:`/重写方法缺陷；或扩展（如 Digital Touch）支持无交互预览/处理。
- 版本差异：部分路径（如 `initWithPluginPayload` 无交互）随 iOS 版本不同（12.1.2 有、更高版本没有）。

## 利用步骤

1. 用 Frida hook Mac 上 iMessage 收发代码（Project Zero 工具），dump 一条消息的二进制 plist 了解字段结构，发送时替换为自定义消息。
2. 解析 `bp`/`ati` 字段（可选 gzip，用 `_FTOptionallyDecompressData` 解压）。
3. 制作 NSKeyedArchiver 归档：选一个允许类（如 NSURL/NSString/NSData）或其子类，构造带恶意字段的 plist（`$class`/`$classes`/`$classname` 与各 key）。
4. 审计阶段：从 `dyld_shared_cache` 用 IDA 载入并跑 ObjC metadata 脚本枚举允许类所有子类，逐个审查 `initWithCoder:` 与被重写方法，寻找越界/类型混淆/UAF。
5. 把归档放进 iMessage plist 的 `bp` 字段发送给目标；观察 SpringBoard 是否 crash，再推进到利用（原文未给完整 exploit）。

## PoC

```text
# iMessage 二进制 plist 字段（原文示例）
to: mailto:TARGET@gmail.com
from: tel:+15556667777
{ gid = "FAA..."; gv = 8; p = ("tel:+15556667777","mailto:TARGET@gmail.com"); pv = 0;
  r = "68DF1E20-..."; t = "Hello World"; v = 1; }
# 关键字段：t 纯文本 / x XML / bid Balloon identifier / bp plugin data / ati attribution info / p participants
# bp 内含 NSKeyedArchiver 序列化对象（$class/$classes/$classname/NS.base/NS.relative …）
```

无完整 exploit PoC（原文为 Project Zero 攻击面研究摘要）。

## 变体与关联

- 同来源其他攻击面：[[mobile-ios-visual-voicemail-sms-imap-server-redirect-cve-2019-8613]]（VVM SMS→IMAP 服务端）、[[mobile-ios-mail-mime-type-decode-selector-injection]]（邮件 MIME 选择器）。
- 相关 CVE：CVE-2019-8624（Digital Touch 越界读）、CVE-2019-8663、CVE-2019-8661、CVE-2019-8646、CVE-2019-8647、CVE-2019-8662、CVE-2019-8641、CVE-2019-8660。
- 边界：黑名单/权限收紧、iOS 修复后不成立；原文未给可利用性证明（如 CVE-2019-8624 很可能无法利用）。

## 检测与防御

- 检测：针对 iMessage 通知/SpringBoard 异常的崩溃日志；iMessage 中的 bp/ati 含非预期类名的 NSKeyedArchiver 结构。
- 防御：系统及时更新（Apple 已修复上述漏洞）；原则上对来自不可信输入的 NSKeyedUnarchiver 使用白名单 + 不允许子类（NSSecureCoding 不能单独保证安全，需审查允许类的子类与重写方法）。
