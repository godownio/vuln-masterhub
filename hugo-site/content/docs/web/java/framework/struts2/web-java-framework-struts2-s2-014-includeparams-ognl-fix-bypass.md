---
id: web-java-framework-struts2-s2-014-includeparams-ognl-fix-bypass
title: Struts2 S2-014：S2-013 补丁只限制 %{(#exp)} 形式 OGNL，%{exp} 形式仍经 includeParams 触发；最终修复把 UrlHelper 的 translateAndEncode/translateAndDecode 换成纯 encode/decode
type: scenario
domain: web
path: web/java/framework/struts2
technique: struts2-s2-014-includeparams-ognl-fix-bypass
tags:
- java
- struts2
- ognl
- expression-injection
- rce
- includeparams
- patch-bypass
- s2-014
cve:
- CVE-2013-2115
severity: critical
confidence: medium
affected_versions: S2-013 官方公告截图：Struts 2.0.0 - Struts 2.3.14（建议升级 2.3.14.1）；S2-014 为 S2-013 修复不完整所致，原文未给 S2-014 影响区间；分析环境 struts2-core 2.2.3
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1435
  verified_at: '2026-12-20T19:10:03+08:00'
  notes: 已对照原文与图 01-14 核对：img 01 S2-013 官方公告（Affected Software Struts 2.0.0 - Struts 2.3.14、Recommendation 2.3.14.1）、→2（img 02）、Runtime.exec（img 03）、调试链（parseQueryString 的 translateAndDecode 只是解码层、真正求值在 buildParametersString→buildParameterSubstring→translateAndEncode，img 04-11）、%{(#exp)} 被 S2-013 补丁限制而 %{exp} 仍可触发（原文文字）、最终修复 translateAndEncode→encode 与 translateAndDecode→decode（img 12-14）均与原文一致；原文无 S2-014 具体 payload（卡内 PoC 标无 PoC，confidence medium）；affected_versions 中 2.0.0-2.3.14 与 2.3.14.1 取自 img 01 原文标记、2.2.3 为原文所述分析环境，S2-014 区间原文未给已注明，无猜测；未复现
url: /docs/web/java/framework/struts2/web-java-framework-struts2-s2-014-includeparams-ognl-fix-bypass/
draft: false
kb_aliases:
- S2-014
- CVE-2013-2115
- S2-013 修复不完整
- includeParams 补丁绕过
- translateAndEncode 改为 encode
- '%{exp} 形式 OGNL'
---

## 一句话结论

S2-013 的官方修复（2.3.14.1）只限制了 `%{(#exp)}` 形式的 OGNL 求值，同一条 includeParams 求值路径上的 `%{exp}` 形式依然能触发，构成 S2-014；最终修复在 UrlHelper/DefaultUrlHelper 上动刀——`buildParameterSubstring` 的 `translateAndEncode(name/value)` 改为纯 `encode`（只 URLEncoder，不再 translateVariable），`parseQueryString` 的 `translateAndDecode` 改为 `decode`，从 URL 参数处理里彻底移除 OGNL 求值。

## 原理

- 触发路径（与 S2-013 相同）：`<s:url>`/`<s:a>` 且 `includeParams=get/all` → 渲染时 `ServletUrlRenderer.renderUrl → Component.determineActionURL → UrlHelper.buildUrl → buildParametersString → buildParameterSubstring → translateAndEncode(name/value) → translateVariable → TextParseUtil.translateVariables(input, valueStack)`，把参数名/值里的 `${...}`/`%{...}` 占位符送 OGNL 求值。
- 原文调试结论：`DefaultUrlHelper.parseQueryString` 里的 `translateAndDecode(paramValue)` 只是 URL 解码层（在此下断点计算器不会弹出）；真正求值发生在后面 `buildParameterSubstring` 的 `translateAndEncode(value)`。
- S2-013 的验证 PoC 采用 `%{(#exp)}` 形式（`%{(#_memberAccess[...]=true)(#context[...]=false)(#writer=...)}`）。原文认为官方据此限制了该格式的 OGNL 执行，但 `%{exp}` 形式仍未被拦，于是造成 S2-014。
- 最终修复（原文 diff 截图）：`buildParameterSubstring` 的 `this.translateAndEncode(name)` / `this.translateAndEncode(value)` 分别改为 `this.encode(name)` / `this.encode(value)`；`translateAndEncode` 被 `encode` 取代（只 `URLEncoder.encode(input, encoding)`，无 `translateVariable`）；`parseQueryString` 的 `translateAndDecode(paramName/paramValue)` 改为 `decode(...)`。
- 补丁状态判断：`UrlHelper`/`DefaultUrlHelper` 中若 `buildParameterSubstring` 仍调用 `translateAndEncode`（而不是 `encode`），includeParams 的 OGNL 求值面仍在；反之（encode/decode）即已彻底修复。

## 触发条件

- 目标为已打 S2-013 补丁（2.3.14.1）但尚未应用 encode/decode 最终修复的 Struts2 版本，仍保留 includeParams 的 translateVariables 求值路径；
- 页面存在 `<s:url>`/`<s:a>` 且 `includeParams` 为 `get` 或 `all`；
- 参数值使用 `%{exp}` 形式（不被 S2-013 补丁限制）写入表达式；
- OGNL 沙箱允许相应表达式（静态方法开关等限制见 S2-013 卡与沙箱系列卡）。

## 利用步骤

1. 判定补丁状态：看响应里 includeParams 链接的参数是否仍被求值（`${1+1}` / `%{1+1}` 变 `2`），或反编译 jar 的 `UrlHelper`/`DefaultUrlHelper`：`buildParameterSubstring` 调 `translateAndEncode` 即仍在求值。
2. 若 S2-013 的 `%{(#...)}` 形式已被拦，按原文描述改用 `%{exp}` 形式构造表达式。
3. 表达式内容按目标版本的 OGNL 沙箱选型（2.3.14.1 前可直接 `#_memberAccess['allowStaticMethodAccess']=true` + `@java.lang.Runtime@getRuntime().exec(...)`）。
4. 验证修复是否到位：最终修复版本中 `buildParameterSubstring` 只调用 `encode`、`parseQueryString` 只调用 `decode`，不再进 `translateVariables`。

## PoC

无 PoC（原文未给出 S2-014 的具体 payload 与复现，只给出 S2-013 的验证 PoC 与最终修复 diff）：

```text
# 原文给出的 S2-013 验证 PoC（被 S2-013 补丁限制的 %{(#exp)} 形式）
%{(#_memberAccess['allowStaticMethodAccess']=true)(#context['xwork.MethodAccessor.denyMethodExecution']=false)(#writer=@org.apache.struts2.ServletActionContext@getResponse().getWriter(),#writer.println('hacked'),#writer.close())}
```

## 变体与关联

- 关联：[[web-java-framework-struts2-s2-013-includeparams-ognl-rce]]（同一 sink 的前身与完整利用链：includeParams → translateAndEncode → translateVariables；本卡是补丁后的版本窗口与最终修复点）。
- 关联：[[web-java-framework-struts2-s2-015-wildcard-result-ognl-rce]]、[[web-java-framework-struts2-s2-016-legacy-version-ognl-rce]]（同期 OGNL 注入入口）。
- 关联：[[web-java-framework-struts2-s2-002-includeparams-xss]]（同名 includeParams 的另一类漏洞：HTML 注入）。
- 边界：S2-014 的官方影响区间与修复版本号原文未给出；原文只给最终修复的 diff 截图与「限制 `%{(#exp)}`、仍有 `%{exp}`」的文字说明，未给出具体绕过 payload。

## 检测与防御

- 升级到把 `UrlHelper`/`DefaultUrlHelper` 的 `translateAndEncode`/`translateAndDecode` 改为 `encode`/`decode` 的版本（最终修复）；只限制特定表达式形式的 S2-013 补丁不够——S2-014 就是对它的绕过。
- 标签层不用 `includeParams=get/all`。
- 检测：请求参数中出现 `%{`、`%24%7B`、`${`、`_memberAccess`、`@java.lang.Runtime@`；核对 jar 中 `UrlHelper.buildParameterSubstring` 是否仍调用 `translateAndEncode`。
- 回归测试：对 `%{(#...)}` 与 `%{...}` 两种形式分别做求值探针。
