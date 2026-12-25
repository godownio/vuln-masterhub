---
id: web-generic-auth-saml-nameid-xml-comment-text-split
title: SAML NameID 中插入 XML 注释分裂文本节点：签名规范化忽略注释仍有效，部分 XML 库只取首段文本导致身份伪造
type: scenario
domain: web
path: web/generic/auth
technique: saml-xml-comment-nameid-text-node-split
tags:
- saml
- saml2
- sso
- xml-signature
- canonicalization
- xml-comment
- text-node
- authentication-bypass
- identity-forgery
- duo-labs
cve:
- CVE-2017-11427
- CVE-2017-11428
- CVE-2017-11429
- CVE-2017-11430
- CVE-2018-0489
- CVE-2018-7340
affected_versions: Duo Network Gateway < 1.2.10（原文：1.2.10 版本发布修复，低于 1.2.10 需升级）
severity: high
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1359
  verified_at: '2026-12-17T12:19:41+08:00'
  notes: 已对照原文与披露时间线图核对：NameID 注释分裂文本节点原理、lxml/REXML/ElementTree 行为差异、NameID payload、6 个 CVE 与受影响产品列表、Duo Network Gateway 1.2.10 修复说明均一致；affected_versions 已精简为原文明确给出的 Duo Network Gateway < 1.2.10（原文另列受影响的库未给版本区间）；原文无完整 SAMLResponse 报文，未在本库复现。
url: /docs/web/generic/auth/web-generic-auth-saml-nameid-xml-comment-text-split/
draft: false
kb_aliases:
- Duo Labs SAML 漏洞
- SAML XML 注释注入
- SAML NameID 注释截断
- SAML comment split
- XML canonicalization 注释绕过
- CVE-2017-11427
- CVE-2017-11428
- CVE-2017-11429
- CVE-2017-11430
- CVE-2018-0489
- CVE-2018-7340
---

## 一句话结论

SAML 断言的 `NameID` 里插入 XML 注释（如 `user@user.com<!---->.evil.com`）：SP 验签时 XML 规范化（exc-c14n）会忽略注释，签名照常有效；而不少 XML 库的文本提取 API（Python lxml 的 `.text`、Ruby REXML 的 `get_text`）只返回元素下第一个文本节点，于是 SP 读到的是注释前的 `user@user.com`——攻击者用自己可注册的 `user@user.com.evil.com` 账号的合法签名断言即可伪造 `user@user.com` 身份登录（Duo Labs 发现，波及多个 SAML 实现）。

## 原理

- **SAML 响应结构**：`<Assertion ID="_id1234"><Subject><NameID>user@user.com</NameID></Subject></Assertion>`，签名在 `<Signature>` 中经 `<SignedInfo><Reference URI="#_id1234">` 对 Assertion 计算；SP 验签通过后把 NameID 当作用户标识完成登录。
- **规范化忽略注释**：XML 规范化（Canonicalization）让逻辑等价的 XML 有相同字节表示；最常见的 `http://www.w3.org/2001/10/xml-exc-c14n#`（exc-c14n）默认不保留注释（`WithComments` 变体才保留）。因此往已签名的 SAML 里插 XML 注释不会改变规范化结果，签名不失效。
- **文本节点分裂**：`<NameID>klud<!-- a comment? -->wig</NameID>` 在 XML 树里是 text(`klud`)、comment、text(`wig`) 三个子节点。Python lxml 的 `.text` 只返回首个文本节点 → `klud`；Ruby REXML 的 `get_text` 也只返回第一个 Text node；而 Python 标准库 `xml.etree.ElementTree` 的 `.text` 返回 `kludwig`。部分实现还用"只取节点第一个子节点内部文本"手工提取，结果同样是截断前缀。
- **组合成漏洞**：攻击者以自有账号 `user@user.com.evil.com` 从 IdP 获得合法签名的 SAML 响应，把 NameID 改成 `user@user.com<!---->.evil.com`——验签通过（注释被规范化删掉），业务读取 NameID 得到 `user@user.com`（受害账号），实现不知密码的登录/身份伪造。
- **影响面**：Duo Labs 公布的受影响实现：OneLogin python-saml（CVE-2017-11427）、OneLogin ruby-saml（CVE-2017-11428）、Clever saml2-js（CVE-2017-11429）、OmniAuth-SAML（CVE-2017-11430）、Shibboleth（CVE-2018-0489）、Duo Network Gateway（CVE-2018-7340）。是否可利用取决于 IdP/SP 配置：允许自助注册、NameID 允许"前缀+后缀"形态（如 `victim@x.com.evil.com`）时更易利用；SP 若对邮箱域做白名单则更难。

## 触发条件

- 目标 SAML SP 使用受影响的 SAML 处理库/实现（或存在"注释导致只取首段文本"的 XML 提取逻辑），且签名规范化使用不含注释的算法（exc-c14n 等默认）。
- 攻击者持有合法 SAML 身份（可注册账号），且该标识可以是受害者标识加后缀（如邮箱 `victim@corp.com.evil.com`）——取决于 IdP 注册策略与 SP 的标识校验。
- 若 SP/IdP 强制 2FA：此漏洞只绕过第一因素；若 IdP 同时负责第一、二因素，则可能两者都绕过。

## 利用步骤

1. 用形如 `user@user.com.evil.com` 的账号在 IdP 注册并登录，抓取发往 SP 的已签名 SAMLResponse。
2. 解码 SAMLResponse，定位 `<NameID>user@user.com.evil.com</NameID>`，在目标用户名后插入注释：`<NameID>user@user.com<!---->.evil.com</NameID>`。
3. 重新编码并把 SAMLResponse 提交到 SP 的 ACS 端点。
4. SP 验签通过（规范化忽略注释），文本提取得到 `user@user.com`，以受害者身份登录/接管。
5. 若 SP 禁止自助注册，需先取得任意可控标识的合法账号再寻找可截断前缀的目标身份；若 SP 有域名白名单，攻击受限于允许域。

## PoC

```xml
<!-- 攻击者合法身份 user@user.com.evil.com 的断言，在 NameID 中插入注释 -->
<Subject>
    <NameID>user@user.com<!---->.evil.com</NameID>
</Subject>
```

库行为差异验证（说明为什么被读成前缀）：

```python
# lxml：.text 只返回第一个文本节点
from defusedxml.lxml import fromstring
data = fromstring("<NameID>klud<!-- a comment? -->wig</NameID>")
data.text               # 'klud'

# Python 标准库 ElementTree：合并文本
import xml.etree.ElementTree as et
et.fromstring("<NameID>klud<!-- a comment? -->wig</NameID>").text  # 'kludwig'

# Ruby REXML get_text: 返回第一个 child Text node（同类截断行为）
```

原文给出的完整 payload 即上例 NameID（`user@user.com<!---->.evil.com`），未给出完整 SAMLResponse 报文与复现环境；未在本库复跑。

## 变体与关联

- 其它 SAML 签名绕过：[[web-generic-auth-saml-xml-signature-wrapping-xsw]]（XML Signature Wrapping）、[[web-generic-auth-saml-xpath-digestvalue-signature-bypass]]（CVE-2024-45409 XPath DigestValue 注入）。
- SAML 解析前处理相关：[[web-generic-xxe-saml-acs-parse-before-signature]]；恶意 IdP 伪造断言：[[cloud-cloud-iam-okta-malicious-saml-idp-assertion-any-user]]。
- 通用思维：凡"签名规范化后的字节"与"业务提取文本的方式"不一致（注释、实体、空白、命名空间等）的 XML 签名场景都可能有同类绕过；修复方式互相可参考。
- 边界：SP 若用 `WithComments` 规范化（`http://www.w3.org/2001/10/xml-exc-c14n#WithComments`）则插入注释会使签名失效；修复后的库会读取元素全部文本。

## 检测与防御

- 检测：SAMLResponse 的 NameID 等标识字段中出现 `<!--` 注释；断言里的 NameID 与登录后的用户名不一致；新注册账号名与已有高权账号呈"前缀+后缀"关系。
- 防御：升级受影响 SAML 库/实现（lxml/REXML 类提取改为拼接全部文本节点或验签后使用规范化文档）；规范化算法改用 `exc-c14n#WithComments`（需 IdP/SP 支持且算法标识不可被篡改）；对 NameID 做精确匹配/域白名单；限制自助注册或人工审批；Duo Network Gateway 升级到 1.2.10+；启用 2FA。
