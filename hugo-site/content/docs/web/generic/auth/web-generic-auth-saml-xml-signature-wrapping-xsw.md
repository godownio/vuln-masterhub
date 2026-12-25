---
id: web-generic-auth-saml-xml-signature-wrapping-xsw
title: SAML XML 签名包装（XSW-1~8）：验签按 ds:Reference URI 定位、业务按树导航取数，复制/嵌套断言让 SP 采信未签名断言
type: scenario
domain: web
path: web/generic/auth
technique: saml-xml-signature-wrapping-xsw
tags:
- saml
- saml2
- sso
- xml-signature
- xsw
- signature-wrapping
- authentication-bypass
- identity-forgery
- saml-raider
- burp
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1328
  verified_at: '2026-12-16T17:22:48+08:00'
  notes: 已对照原文核对（content.md 全文 + 22 张截图）：XSW-1~8 结构描述、SAML Raider 拦截/Repeater/Apply XSW 测试步骤与原文一致；原文无受影响版本，未设 affected_versions；XSW 家族为通用机制，未绑定特定组件版本，手工流程无代码 PoC 属原文实际形态，非未打通漏洞。
url: /docs/web/generic/auth/web-generic-auth-saml-xml-signature-wrapping-xsw/
draft: false
kb_aliases:
- XML Signature Wrapping
- XSW
- SAML 签名包装
- SAML 签名绕过
- XSW-1
- XSW-8
- SAML Raider XSW
- Response Wrap
- Assertion Wrap
---

## 一句话结论

SAML 的 XML 签名包装（XML Signature Wrapping，XSW）攻击利用同一个 XML 文档在“验签”与“业务解析”两个阶段被不同的方式定位：验签方按 `<ds:Reference URI="#ID">` 去验证被签元素，业务方却按文档树自上而下导航去取它认为的 Response/Assertion。攻击者在保留原始已签名断言（签名仍可验真）的同时，复制/移动/嵌套断言并注入自己控制的断言（改成管理员 NameID/属性），使 SP 最终采信攻击者未签名的断言而完成任意身份登录。本文按 XSW-1~XSW-8 八个变体（对应 Burp 插件 SAML Raider 的 XSW1~XSW8）梳理结构，并给出拦截 SAMLResponse → Repeater → Apply XSW → 重放验证的手动测试流程。

## 原理

- **两步定位的错位**：XML 签名验证时，应用定位 `<ds:Signature>` 下的 `<ds:Reference>`，用其 `URL/URI` 属性（形如 `#_df55...`）确定被签名的是哪个元素并验证签名；验签通过后，同一应用的 XML 解析器用自上而下的树导航来找它实际要用的元素。正常情况下两者命中同一元素。
- **XSW 的基本手法**：攻击者把被签名的内容移动到文档的其它位置，并放入攻击者控制的 XML 元素顶替原位置，且不让 XML 文档变得非法；目标是让解析器在验签后拿到的是攻击者控制的（未签名）元素，而不是被验证的那个元素。
- **SAML 语境**：`<samlp:Response>` 与 `<saml:Assertion>` 各自带 ID，`ds:Reference URI` 引用其中一个；SP 从 Assertion 中取 NameID/属性完成登录。复制出额外的 Response/Assertion、把原始 Signature 放到仍能通过验签的位置，同时把恶意身份写进解析器会先取到的元素，就出现“签名有效、但采信的是攻击者的断言”。
- **八个变体**（原文对 SAML Raider 中 8 个 XSW 选项的对应说明）：
  - **XSW-1（Response Wrap）**：复制 SAML Response 与 Assertion，把原始签名作为复制出来的 Response 的子元素插入（封装签名形态）；假设解析器在验签后从文档顶部找到并使用了复制的 Response，而不是原始被签名的 Response。
  - **XSW-2（Response Wrap）**：思路同 XSW-1 处理 Response，区别仅是签名类型为分离签名（detached），XSW-1 为封装签名（enveloped）；恶意响应位置不变。
  - **XSW-3（Assertion Wrap）**：把复制的 Assertion 插为根 Response 元素的第一个子元素，原始断言是复制断言的兄弟节点。
  - **XSW-4**：与 XSW-3 相同位置插入，区别是原始断言成为复制断言的子节点。
  - **XSW-5（Assertion Wrap）**：签名与原始断言不属封装/分离任一标准形态——复制的 Assertion 封装签名。
  - **XSW-6**：复制断言插入位置同 XSW-4/5；复制的 Assertion 封装签名，签名又封装原始断言。
  - **XSW-7**：插入 Extensions 元素并把复制的 Assertion 作为其子元素（Extensions 是 schema 限制更少的合法元素）。针对 OpenSAML 用 schema 校验比对“验签用的 ID 与处理断言的 ID”这一对策：当复制断言与原断言 ID 相同、且复制断言位于 schema 限制更少元素的子节点时，该对策被绕过。
  - **XSW-8**：XSW-7 攻击模式的变体，换用另一个限制更少的 XML 元素；这一次是原始断言（而不是复制断言）位于该限制较少元素之下（结构图中即被签名 Assertion 被放进 `ds:Object`）。
- **为什么可行 / 边界**：根本上依赖 SP 的“验签定位”与“业务取数”不是同一份数据（不同库、不同解析器、不同遍历顺序、schema 校验先后都会造成差异）。加了“签名引用 ID 必须等于被处理断言 ID”校验（如 OpenSAML）的实现可被 XSW-7/8 的宽松元素形态绕过；严格 schema 校验 + 只用 Reference 指向元素取数 + 拒绝重复 ID 则可阻断。

## 触发条件

- SP 启用 SAML SSO，且对 SAML Response 做 XML 签名验证，但验签（按 `ds:Reference URI` 定位）与业务取值（按文档树位置/首个匹配取 Response 或 Assertion）可能指向不同元素。
- 攻击者持有一份 IdP 合法签发的 SAML Response（任意有效账号登录抓取或截获即可）。
- 解析器允许插入额外的 Response/Assertion，或允许 `samlp:Extensions`、`ds:Object` 等 schema 宽松的合法元素；不拒绝重复 ID/多个 Assertion。
- 目标身份（如 admin）在 SP 侧存在；攻击者能改写断言里的 NameID/属性等身份字段。
- 若 SP 拒绝重复 ID、验签前先严格 schema 校验、且业务只用被签元素数据，则利用失败。

## 利用步骤

1. 用普通账号走一遍 SSO 登录，抓到发往 SP ACS 的 `POST`（含 Base64 的 `SAMLResponse` 表单参数）。
2. Burp 配置拦截规则：Proxy → Options → 新建/编辑拦截规则，`Param name` `Matches` `SAMLResponse`，只拦含 SAMLResponse 参数的请求。
3. 拦截到后按 Ctrl+R（或右键 Send to Repeater）送到 Repeater；保留 Proxy 里的原始请求，每次换变体都从原始请求重发，避免残留上次篡改。
4. 在 Repeater 的 **SAML Raider** 标签页中，“XSW Attacks” 下拉选择 `XSW1`~`XSW8` 之一 → 点 `Apply XSW`（可 `Preview in Browser` 预览）；需要重签时用 XML Signature 区域的 `Remove Signatures` / `(Re-)Sign Assertion` / `(Re-)Sign Message`（证书来自 SAML Raider Certificates 管理器：可导入、克隆、编辑字段后 `Save and Self-Sign`）。
5. 点 Go 发送篡改后的 SAMLResponse。若某个 XSW 变体成功进入 SP，即说明存在 XML 签名包装问题；退出登录后换下一个变体重复。
6. 进一步篡改类似用户标识的属性（例如 user1 → admin 或 NameID 换成高权限用户）验证越权效果。

## PoC

无代码 PoC（原文为 Burp Suite + SAML Raider 的手动流程）：

```text
1) Proxy → Options → Intercept rule: Param name | Matches | SAMLResponse
2) 抓一条 SAMLResponse 请求 → Send to Repeater（原请求留在 Proxy 备用）
3) Repeater → SAML Raider 标签 → XSW Attacks: XSW1..XSW8 → Apply XSW → Go
4) 未成功就换下一个 XSW 变体，始终从原始请求重发
5) 成功后 logout 重登，再把断言里的用户标识改成 admin 等目标身份重试
```

按原文描述简化的 XSW-3 结构示意（把复制的恶意 Assertion 插为 Response 第一个子元素，原始已签名 Assertion 作为兄弟，Signature/Reference 仍指向原始断言 ID）：

```xml
<samlp:Response ID="_resp" ...>
  <saml:Assertion ID="evil">  <!-- 复制/改造的断言，放最前，解析器先取到 -->
    <saml:Subject><saml:NameID>admin@target</saml:NameID></saml:Subject>
  </saml:Assertion>
  <saml:Assertion ID="_orig"> <!-- 原始断言，含指向自身的 Signature/Reference URI="#_orig" -->
    <ds:Signature>...<ds:Reference URI="#_orig">...</ds:Reference>...</ds:Signature>
    <saml:Subject><saml:NameID>user@target</saml:NameID></saml:Subject>
  </saml:Assertion>
</samlp:Response>
```

## 变体与关联

- 同根因（验签与实际采信数据不是同一份）：
  - `web-generic-auth-saml-xpath-digestvalue-signature-bypass`（ruby-saml/GitLab 的 `//ds:DigestValue` 全局 XPath 摘要混淆，CVE-2024-45409）——DigestValue 注入型变体；
  - `web-generic-xxe-saml-acs-parse-before-signature`（SAML ACS 先解析后验签）；
  - `web-java-component-manageengine-cve-2022-47966-saml-xmlsec-xslt-transform-rce`（SAML 签名/转换处理缺陷）；
  - `cloud-cloud-iam-okta-malicious-saml-idp-assertion-any-user`（恶意 IdP 伪造断言）。
- 变体：无签名校验或签名不覆盖属性时，用消息编辑器直接改 SAMLResponse 的 AttributeValue/NameID 即可生效；针对 OpenSAML 的 ID 一致性校验用 XSW-7/8 的 Extensions/Object 宽松元素。
- 边界：现代 SAML 库（严格 schema 校验、拒绝重复 ID、仅用 Reference 指向元素、签名覆盖全部业务字段）大多阻断 XSW。

## 检测与防御

- 修复：验签与业务取数使用同一元素——直接以 `ds:Reference URI` 指向的元素为准，验签后不再重新树导航查找；拒绝重复 ID 与多余 Assertion/Signature；先严格 schema 校验、验签通过后才提取身份字段。
- 检测：SAMLResponse 解码后出现多个 Response/Assertion 或多个 `ds:Signature`/重复 ID、`samlp:Extensions` 或 `ds:Object` 内含 Assertion、签名覆盖的断言与业务采信断言（NameID/属性）不一致；IdP 审计日志中的签发 subject 与 SP 登录身份对不上。
- 防御：使用已加固的 SAML 库并跟进补丁；对 SAML 响应做白名单结构校验；关键后台对管理员登录可叠加多因子确认。
- 工具面（原文）：Burp + SAML Raider 可一键套用 8 个 XSW 变体并重签，测试时留意每次从原始报文重发。
