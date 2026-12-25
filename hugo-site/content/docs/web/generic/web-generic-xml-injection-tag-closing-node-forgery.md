---
id: web-generic-xml-injection-tag-closing-node-forgery
title: XML 注入：用户输入未转义拼进 XML 文档，闭合标签注入新元素伪造管理员节点
type: scenario
domain: web
path: web/generic
technique: xml-injection-tag-closing
tags:
- web
- xml
- injection
- tag-closing
- data-forgery
- privilege-escalation
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1241
  verified_at: '2026-12-14T10:16:44+08:00'
  notes: 已对照原文全文与21张图核对：XML/DTD 基础、XML 注入示例（password 字段注入 admin</password></admin><admin id=3>... 新增 hack 管理员节点）与原文一致；卡内已注明原文结果文档为示意、未处理模板尾随闭合标签，并补开吸收节点使文档良构，修正合理。原文其余 XPath/XXE 内容按 skipped 合并到既有卡成立（重跑 dedup top 候选均 related）。文章为科普笔记，未标注受影响版本，未设 versions。端到端效果取决于应用是否信任该 XML；PoC 未本机复跑；frontmatter 无 sources/source_url。
url: /docs/web/generic/web-generic-xml-injection-tag-closing-node-forgery/
draft: false
kb_aliases:
- XML 注入
- XML Injection
- XML 元素注入
- 标签闭合注入
- XML 节点伪造
---

## 一句话结论

当服务端用字符串拼接生成 XML 且把未转义的用户输入放进元素内容或属性值时，攻击者用 `</当前标签>` 闭合结构并追加新的元素，即可改写 XML 文档结构，在 XML 数据存储（如账号库、配置、业务数据）中伪造或覆盖节点，例如插入一个新的管理员账户。

## 原理

- XML 用标签界定数据结构，解析器只认语法结构、不区分「数据」与「代码」。字符串拼接构造 XML 时，用户输入中的 `<`、`>`、`"` 会提前闭合当前元素或属性，后面的内容被解析器当作新的元素/属性。
- 与 HTML 注入同构：输入进入元素文本时用 `</tag><new>...` 闭合后插入兄弟/子节点；进入属性值时先用 `"` 闭合属性再追加属性或标签；进入 CDATA 时可用 `]]>` 结束 CDATA 段再注入。
- 成立前提是攻击者知道或能猜出 XML 结构（标签名与层级）——即「标签闭合 + 表结构」两个要素；结构未知时可先提交 `<`、`&` 等字符观察解析错误或业务行为变化来探测。
- 危害取决于应用如何使用这份 XML：若它被当作账号库/权限配置解析，注入节点等价于新增账户或提权；若作为数据交换/上报报文，可篡改业务字段。

## 触发条件

- 服务端用字符串拼接、sprintf/模板或文本替换生成 XML（账号文件、配置文件、数据导出、SOAP/XML 报文、上报数据等）；
- 用户可控输入进入元素文本、属性值或 CDATA，且没有做 XML 实体转义（`&lt;`/`&gt;`/`&quot;`/`&amp;`）；
- 生成的 XML 随后被解析并信任，用于认证、权限判断或业务数据读写。

## 利用步骤

1. 定位用户输入在生成 XML 中的位置：元素内容、属性值还是 CDATA；
2. 探测结构：提交 `<`、`&`、`"` 等字符，观察解析报错、字段截断或业务行为变化，推断标签名与层级；
3. 构造闭合 + 注入：用 `</当前标签></父标签>` 退出当前位置，再追加完整的新节点；注意模板在输入后通常还有固定的闭合标签（如 `</password>`），需要在新节点后再开一个同名节点把它和后续原有闭合标签「吸收」掉，否则文档不良构、解析失败；
4. 验证篡改效果：新节点是否被业务解析（如新账号可登录、权限字段生效、数据列表出现伪造记录）。

## PoC

原始账号库 XML：

```xml
<manager>
  <admin id="1">
    <username>admin</username>
    <password>admin</password>
  </admin>
  <admin id="2">
    <username>root</username>
    <password>root</password>
  </admin>
</manager>
```

服务端模板把 password 字段拼进 `<password>{input}</password>`。攻击者提交：

```text
admin</password></admin><admin id="3"><name>hack</name><password>hacker</password></admin><admin id="1"><username>admin</username><password>admin
```

拼接后（模板自带的 `</password>` 被末尾重新打开的 `<admin id="1">` 吸收，其后的原有 `</admin>` 正好闭合它，文档保持良构）：

```xml
<manager>
  <admin id="1">
    <username>admin</username>
    <password>admin</password></admin><admin id="3"><name>hack</name><password>hacker</password></admin><admin id="1"><username>admin</username><password>admin</password>
  </admin>
  <admin id="2">
    <username>root</username>
    <password>root</password>
  </admin>
</manager>
```

解析后文档中出现 `id="3"`、用户名为 `hack` 的新 `<admin>` 节点，实现账号伪造/提权。原文结果文档为示意、未处理模板尾随闭合标签；上文补开了吸收节点使其可直接成立（端到端效果仍取决于应用是否信任该 XML）。

## 变体与关联

- **属性注入**：输入位于属性值时先用 `"` 闭合，再追加 `other="value"` 或新标签；
- **CDATA 逃逸**：输入位于 `<![CDATA[...]]>` 内时用 `]]>` 结束 CDATA 再注入；
- **登录 XML 拼接**：登录参数拼进 `<user v="..."/>` 后闭合引号/标签改变认证语义（见 [[web-generic-auth-strpos-negation-xml-login-injection]]）；
- **同 XML 入口的其他注入层**：查询层 XPath 注入（见 [[web-generic-xpath-auth-bypass]]、[[web-generic-xpath-blind-boolean-extraction]]）、实体层 XXE（见 [[web-generic-xxe-inband-file-read-default-insecure]]、[[web-generic-xxe-oob-exfil]]）；
- **报文/文档类入口**：SOAP 消息、XML 数据导出/导入、上传后解析的 XML 类文件同样适用标签闭合思路。

## 检测与防御

- **根治**：不要用字符串拼接构造 XML，改用 DOM/SimpleXML/lxml 的节点 API 设置文本值（库自动做实体转义）；必须拼模板时对每个插入点做 XML 实体编码（PHP `htmlspecialchars($s, ENT_XML1)`、Python `xml.sax.saxutils.escape`、Java 对应 XML 转义工具）。
- **校验**：对生成的 XML 做 DTD/XSD schema 校验，结构不符合即拒绝；输入侧对 `<`、`>`、`&`、`"`、`]]>` 做白名单或编码。
- **检测**：请求参数出现 `</`、`<admin`、`]]>`、属性闭合 `">` 等结构特征；XML 解析异常日志；业务数据中出现来源不明的新节点。
- **边界**：仅过滤 `<`/`>` 而不处理 `&`、引号与 CDATA 结束符通常可绕过；把输入放进 CDATA 也不是安全做法（`]]>` 可逃逸）。
