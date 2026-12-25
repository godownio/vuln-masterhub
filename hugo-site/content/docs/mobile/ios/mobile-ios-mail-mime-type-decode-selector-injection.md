---
id: mobile-ios-mail-mime-type-decode-selector-injection
title: iPhone 原生邮件客户端 MIME 类型拼接方法名 decode<MIME> 动态调用未预期选择器致内存破坏（CVE-2019-8626）
type: scenario
domain: mobile
path: mobile/ios
technique: ios-mail-mime-type-dynamic-selector
tags:
- ios
- mail
- mime
- objc
- selector
- memory-corruption
cve:
- CVE-2019-8626
severity: medium
confidence: low
status: verified
created: '2026-12-14'
updated: '2026-12-15'
affected_versions: iOS 11.3.1（原文发现版本；iOS 12 已不可利用）
verification:
  verified_by: V1280
  verified_at: '2026-12-15T01:45:26+08:00'
  notes: '已对照原文核对：MFMimePart _contents:toOffset:resultOffset:downloadIfNecessary:asHTML:isComplete: 把 MIME 类型串拼到 decode 后动态调用选择器致内存损坏、iOS 11.3.1 发现/ iOS 12 因选择器功能变化不可利用但可能 crash、CVE-2019-8626 与原文一致；affected_versions 按原文写 iOS 11.3.1 并注明原文发现版本与 iOS 12 不可利用；原文未给 PoC，卡片已如实注明；confidence low 合理；无 sources 字段；未验证点：无畸形 MIME 示例，未验证具体选择器'
url: /docs/mobile/ios/mobile-ios-mail-mime-type-decode-selector-injection/
draft: false
kb_aliases:
- MIME 类型选择器注入
- decode 拼接 MIME
- MFMimePart _contents
- CVE-2019-8626
- iOS 邮件 MIME 漏洞
---

## 一句话结论

iOS 原生邮件客户端解析 MIME 消息时，`[MFMimePart _contents:toOffset:resultOffset:downloadIfNecessary:asHTML:isComplete:]` 按 MIME 类型选择解码器：它把传入消息里的 MIME 类型字符串直接追加到字符串 `"decode"` 后调用结果方法（选择器），攻击者控制的 MIME 类型即可让客户端调用非预期选择器导致内存损坏；原文在 iOS 11.3.1 发现该问题（CVE-2019-8626），iOS 12 因相关选择器功能变化而不可利用，但仍可能 crash。

## 原理

- Objective-C 的方法调用由选择器（selector）字符串决定，运行时可按字符串动态发出消息。`MFMimePart` 处理 incoming MIME 消息时「根据 MIME 类型分发给特定解码器」，实现方式是把消息中的 MIME 类型字符串拼在 `"decode"` 之后当作方法名调用。
- MIME 类型来自攻击者发送的邮件，是非受信任输入：构造畸形/非预期 MIME 类型可以让拼接出的名字命中客户端并不打算暴露给该路径的既有方法（selector），产生非预期调用并导致内存破坏（CVE-2019-8626）。
- 该问题只影响 iOS 11.3.1 时期：iOS 12 中相关选择器实现的功能发生变化，原文判断已不可利用，但仍可能引发 crash。
- 这是 iOS 邮件（同一 MIME/IMAP 代码路径）远程攻击面的一部分：邮件可完全远程送达，但实际严重性受「是否使用原生邮件客户端」「邮件提供商会否过滤/删除触发漏洞所需的畸形 MIME 组件」影响；原文称 Gmail 登录原生客户端也受该 bug 影响（是否常见配置不明）。

## 触发条件

- 目标使用 iOS 原生邮件客户端收取攻击者发出的邮件（第三方客户端不经该代码路径）。
- 邮件服务商不过滤/删除畸形 MIME 组件。
- 设备为 iOS 11.3.1（原文发现版本）；iOS 12 上该调用链不可利用。

## 利用步骤

1. 构造一封 MIME 畸形邮件，使 MIME 类型字段被拼成非预期的 `decode<…>` 选择器名。
2. 将邮件发送给使用 iOS 原生邮件客户端的受害者，客户端解析 `MFMimePart` 时触发非预期选择器调用（可能 crash / 内存破坏）。
3. 进一步利用需结合具体选择器实现（原文未公布 PoC/利用链）。

## PoC

无 PoC（原文仅描述根因与影响版本，未给畸形 MIME 示例与利用代码）。

## 变体与关联

- 同类缺陷模式：把攻击者输入拼进方法名/类名再动态调用（selector/reflection 注入），在 Objective-C 的 `NSSelectorFromString`/`performSelector:` 或 Java 反射、PHP 可变函数中都可能出现。
- 同来源其他攻击面：[[mobile-ios-visual-voicemail-sms-imap-server-redirect-cve-2019-8613]]、[[mobile-ios-imessage-bp-nskeyedunarchiver-zero-click-attack-surface]]。
- 边界：第三方邮件客户端、邮件网关过滤畸形 MIME、或 iOS 12+ 修复后不成立。

## 检测与防御

- 检测：iOS 原生邮件客户端解析特定邮件后崩溃/异常退出；邮件网关对畸形 MIME 类型的告警。
- 防御：升级 iOS；邮件服务商对畸形 MIME 做归一化/过滤；代码层不要用输入拼接方法名，应用显式白名单映射（MIME type → 固定解码器）。
