---
id: web-generic-xss-dataset-xml-metadata-name-cdata-main-domain
title: 公共数据可视化平台数据集包元数据未转义：dataset.xml 名称字段经 CDATA 注入脚本在平台主域形成存储型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: dataset-metadata-xml-stored-xss
tags:
- xss
- stored-xss
- xml
- metadata
- cdata
- dataset
- upload
- main-domain
- data-visualization
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1473
  verified_at: '2026-12-21T13:58:37+08:00'
  notes: 已对照原文与截图核对：dataset.xml 元数据 name 用 CDATA 注入 script 在平台主域形成存储型 XSS；厂商/产品/API 名已匿名化未入卡；原文无版本表述，affected_versions 留空
url: /docs/web/generic/xss/web-generic-xss-dataset-xml-metadata-name-cdata-main-domain/
draft: false
kb_aliases:
- 数据集元数据存储型 XSS
- dataset.xml 元数据 XSS
- 数据集上传主域存储型XSS
- 数据可视化平台存储型XSS
- XML 元数据 CDATA 注入脚本
- 公共数据集共享 XSS
---

## 一句话结论

某公共数据可视化平台允许任意用户上传「XML 元数据 + CSV 数据」的数据集归档并公开分享；平台把归档中 `dataset.xml` 的元数据字段（如 `<info><name><value>` 的数据集名称）当作可信文本直接渲染进平台主域页面，未做 HTML 转义，攻击者把 `<script>` 放进 `<value>`（用 XML CDATA 包裹避免被 XML 解析器当成标记），上传并分享后，任何查看该数据集的用户都会在平台主域的上下文中执行攻击者的 JavaScript。

## 原理

- **平台业务**：该公共数据资源管理器用于浏览、可视化大规模数据集（政府支出、世界银行数据等）。用户可上传自己的数据集归档（zip 内为 `dataset.xml` 元数据 + 多个 CSV 数据文件），上传后可预览、分享、公开。
- **元数据进入主域 HTML 但无输出编码**：平台会「无视上下文」地使用归档中的某些元数据，未考虑这些数据的编码或校验问题。数据集名称等字段来自 `<info><name><value>…</value></name></info>`，在页面模板中按 HTML 渲染，未做实体转义（作者未具体描述渲染点，凡展示名称的页面均为潜在触发点）。
- **CDATA 的作用**：`<value>` 的文本若直接写 `<script>…</script>` 会被 XML 解析器当作子元素，导致取值异常或结构破坏；用 `<![CDATA[<script>…</script>]]>` 包裹后，XML 解析器把内容当纯文本取出来，字符串里仍带原始 `<script>` 标签，随后进入 HTML 输出即执行。CDATA 只是让 payload 顺利通过 XML 层，并非安全控制。
- **存储型与主域危害**：数据集上传后持久化并可公开分享，payload 随数据集记录存库；查看者（含其他用户在平台主域）每次打开都会触发。脚本运行在平台主域源内，可读取同源 Cookie/发起同源操作、投放任意 JavaScript（原文举例可植入挖矿脚本）。
- **为什么成立**：整条链路上没有任何一环对「上传归档里的元数据文本」做 HTML 编码：XML 解析器只负责取值、不做安全处理，模板/前端把值直接拼进页面。

## 触发条件

- 平台提供数据集归档上传与分享/公开浏览功能，归档内的 XML 元数据字段（名称、描述等的 `<value>`）会被平台页面展示。
- 展示元数据的页面未对内容做 HTML 实体编码（模板未转义或前端按 HTML 插入）。
- 攻击者账号可上传并公开分享数据集（任意注册用户即可）。
- 页面无阻断内联脚本的 CSP。

## 利用步骤

1. 本地创建数据集目录：编写 `dataset.xml`，把 `info/name/value` 改为 CDATA 包裹的脚本；同时放入若干 CSV 数据文件使数据集合法。
2. 打包：`zip -r poc *`，得到平台要求的可上传归档。
3. 在平台上传该数据集，并公开分享/发布。
4. 任何访问该共享数据集页面的人，浏览器都会在平台主域上下文执行 payload（原文用 `confirm(document.domain)` 验证域上下文）；实际利用时替换为窃取同源数据/会话或发起同源操作。

## PoC

```xml
<info>
  <name>
    <value><![CDATA[<script>confirm(document.domain)</script>]]></value>
  </name>
    <description>
      <value>Some very interesting statistics about countries</value>
    </description>
    <url>
      <value>http://example.com</value>
    </url>
</info>
```

```bash
# 打包上传（目录内为 dataset.xml 与若干 CSV）
zip -r poc *
```

上传并公开分享后，查看数据集即弹 `document.domain`（证明在平台主域源内执行）。

## 变体与关联

- 同类「导入/上传数据进入页面未转义」：[[web-generic-xss-excel-import-cell-stored]]（Excel 单元格导入后展示）、[[web-generic-xss-upload-filename-stored]]（上传文件名回显）、[[web-generic-xss-microstrategy-uploadfile-task-content-xss]]（上传文件内容回显）。
- XML 上下文相关：[[web-generic-xss-xml-cdata-breakout-xhtml-namespace-script]]（CDATA 断出后在 XHTML 命名空间执行 script）。
- 同一数据集包功能的另一条链：[[web-generic-ssrf-dataset-remote-file-url-error-banner]]（远程数据源 URL 致 SSRF）。
- 变体：任何「上传结构化数据（XML/JSON/YAML/CSV）的元数据 + 公开分享预览」的平台都可按同样思路测试：找一个最终上屏的元数据字段，按所在 XML 上下文用 CDATA（或实体编码）保住 payload，再验证输出端是否转义。

## 检测与防御

- 输出侧按上下文做 HTML 实体编码：元数据即便来自结构化归档也必须当不可信输入处理，禁止直接拼进 HTML/模板。
- 对上传的数据集元数据做白名单式清洗（限制允许的标签/字符）或按纯文本展示；不要依赖 XML/CSV 解析层做安全过滤。
- 部署 CSP 限制内联脚本，缩小主域 XSS 的利用面；共享数据集页面与主会话域尽量隔离（独立子域/沙箱 iframe）。
- 检测：数据集名/描述中出现 `<script`、`<![CDATA[`、`on*=` 等标签型内容；CSP 报告或 WAF 日志中看上传归档 XML 的 `<value>` 字段。
