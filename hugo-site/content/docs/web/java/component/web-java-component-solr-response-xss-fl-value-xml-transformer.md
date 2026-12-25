---
id: web-java-component-solr-response-xss-fl-value-xml-transformer
title: Solr 响应注入 XSS：fl 里用 ValueAugmenterFactory（name:[value v='…']）塞入任意内容，再搭 [xml] 转换器把未转义内容原样回显到结果文档
type: scenario
domain: web
path: web/java/component
technique: solr-fl-value-augmenter-xml-transformer-response-xss
tags:
- solr
- java
- xss
- response-injection
- fl-parameter
- value-augmenter
- xml-transformer
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1283
  verified_at: '2026-12-15T03:50:43+08:00'
  notes: 已对照 content.md 与图04 核对：fl=price,name:[value+v='<a:script ...>'],name:[xml] 请求与未转义 XML 响应截图完全一致；ValueAugmenterFactory/Xml Transformer 说明一致；原文注『7.6 以上无法造成 XXE；5.2 后引入 RawValueTransformerFactory』已保留；未本机复现。
url: /docs/web/java/component/web-java-component-solr-response-xss-fl-value-xml-transformer/
draft: false
kb_aliases:
- Solr fl 注入 XSS
- ValueAugmenterFactory XSS
- solr value augmenter
- fl name:[value v=
- Solr xml transformer XSS
- Solr 响应注入
---

## 一句话结论

Solr 查询的 `fl`（返回字段）参数可以用 `[value v='...']`（ValueAugmenterFactory）给文档“凭空”添加一个值为任意字符串的字段；若同时对该字段用 `[xml]` 转换器（`name:[xml]`），服务器端提供的值会被解析并原样回显到结果文档里、不做转义，从而把 `<a:script ...>alert(1)</a:script>` 等 HTML/JS 注入进去——在响应被浏览器渲染的场景下形成 XSS（还可用 `[value]` 注入其它字段）。

## 原理

- **fl 与 transformer**：Solr 的 `fl` 参数除了列字段名，还能写 `[transformer]`（结果文档转换器）。`name:[value v='xxx']` 走 ValueAugmenterFactory，把该字段值替换为查询里指定的任意字符串 `'xxx'`；`name:[xml]` 走 Xml Transformer，把服务器端提供的值按 XML 解析后写回结果文档。
- **不转义**：两者组合后，注入内容（`<a:script xmlns:a="http://www.w3.org/1999/xhtml">alert(1)</a:script>`）作为字段值出现在 XML 响应里原样输出、不发生转义（原文响应截图可见）。
- **为什么能 XSS**：Solr 响应（`wt=xml`）被浏览器/前端当 HTML 渲染（或反射到页面）时，未转义标签就会执行。该参数若来自用户可控输入（HTTP 参数注入 / 直接暴露的 Solr 前端），攻击者就能注入。
- 原文注：Solr 5.2 之后才引入 RawValueTransformerFactory；7.6 版本以上无法造成 XXE（相关 XML 解析行为的变化）。

## 触发条件

- 攻击者可控制 Solr 查询的 `fl` 参数（直接暴露 Solr，或通过参数注入把 `fl=` 塞进应用对 Solr 的请求）。
- 目标 Solr 版本支持 ValueAugmenterFactory（`[value v='...']`）与 Xml Transformer（`[xml]`）。
- Solr 响应被浏览器/前端渲染为 HTML（或可诱导用户访问含该响应的 URL 且浏览器渲染）。

## 利用步骤

1. 确认能控制 `fl`（请求里 `fl=name,price` 正常返回；改 `fl=name:[value v='test']` 看响应中该字段是否变成 test）。
2. 构造注入：`fl=price,name:[value+v='<a:script+xmlns:a="http://www.w3.org/1999/xhtml">alert(1)</a:script>'],name:[xml]`。
3. 用 `wt=xml&indent=on&q=*` 发送，观察 XML 响应里 `<a:script>` 是否原样出现（不转义）。
4. 诱导受害者访问该 URL/让页面渲染该响应，脚本执行；可换 `document.cookie` 外带等。

## PoC

```text
GET /solr/db/select?indent=on&q=*&wt=xml&fl=price,name:[value+v='<a:script+xmlns:a="http://www.w3.org/1999/xhtml">alert(1)</a:script>'],name:[xml] HTTP/1.1
Host: 127.0.0.1:8983
```

```xml
<!-- 响应中字段值形如（原文截图） -->
<str name="name">...<a:script xmlns:a="http://www.w3.org/1999/xhtml">alert(1)</a:script></doc>
```

原文截图（Solr 6.6.2）显示响应中未转义的 script 标签；未在本机复现。

## 变体与关联

- 同 `fl` 机制（结合参数注入进入）：[[web-java-component-solr-http-parameter-injection-shards-qt-config-update]]。
- 相关 Solr 响应/服务端的漏洞与 XSS 场景：[[web-java-component-solr-cve-2019-0193-dataimport-dataconfig-script-transformer-rce]]、[[web-java-component-solr-velocityresponsewriter-config-rce]]。
- 变体：可换 `[subquery]`/其它 transformer；用不同 XML 命名空间构造可执行的 script。

## 检测与防御

- 限制普通用户直接访问 Solr `/select`；前端不要直接渲染 Solr 原始响应，对响应做 HTML 转义。
- Solr 侧限制可用的 transformer/参数（禁用 value augmenter 或限制 fl 的 transformer 语法）。
- 监控请求中 `fl=` 出现 `[value`、`[xml`、`[subquery` 等 transformer 语法及 `<script`。
- 升级 Solr 并做输入校验；CSP 作为缓解。
