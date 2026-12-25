---
id: web-generic-xslt-include-import-mid-template-injection-bypass
title: XSLT 注入点位于模板中部时用 xsl:include/import 借外部样式表绕过位置限制：注入 </xsl:template><xsl:include href=.../><xsl:template name="a"> 保持良构，把 DOCTYPE 实体/msxsl:script 等载荷迁到攻击者控制的外部 XSLT
type: scenario
domain: web
path: web/generic
technique: xslt-include-import-external-stylesheet-position-bypass
tags:
- xslt
- xsl-include
- xsl-import
- injection
- bypass
- xml
- xxe
- file-read
- web
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1505
  verified_at: '2026-12-22T04:42:49+08:00'
  notes: 已对照原文核对：模板中部注入闭合模板后 xsl:include 外部样式表再重开模板的绕过、include/import 位置差异与外部文件来源均与原文一致。
url: /docs/web/generic/web-generic-xslt-include-import-mid-template-injection-bypass/
draft: false
kb_aliases:
- xsl:include 注入绕过
- xsl:import 外部样式表
- XSLT 模板中部注入
- XSLT 位置限制绕过
- 外部 XSLT 加载
- xsl include href 攻击
---

## 一句话结论

当 XSLT 注入点位于已有样式表的中间（如 `xsl:template` 内部或某个用户可控字符串），无法在文档顶部插入 `<!DOCTYPE>`、顶层扩展命名空间或 `msxsl:script`、`xsl:template` 等顶层元素时，可以注入 `</xsl:template><xsl:include href="external_transform.xslt"/><xsl:template name="a">` 闭合后重新打开模板、保持整份样式表良构；被引用的外部 XSLT（托管在攻击者服务器上的 URL，或预先上传到目标服务器的 XML 文件）会被当作完整样式表解析，从而把 XXE 外部实体、内嵌脚本块等「必须位于文档顶部」的攻击迁到外部文件中执行。

## 原理

- **XSLT 语法约束**：`xsl:template` 必须是 `xsl:stylesheet` 的子元素，不能在模板内部嵌套 `xsl:include`；XSLT 文档在注入后仍必须是良构 XML 才能被解析。注入点若在模板中部，直接写 `<!DOCTYPE>` 或 `msxsl:script` 会破坏结构或放错层级。
- **闭合再重开即逃逸**：注入点只能写文本时，先写 `</xsl:template>` 结束原模板，再在 `xsl:stylesheet` 层级写 `<xsl:include href="external_transform.xslt"/>`，最后用 `<xsl:template name="a">` 重新开一个模板包住后续原有内容。整份文档结构恢复良构，注入的 include 成为顶层元素。
- **外部样式表完整执行**：XSLT 处理器加载 `xsl:include` 指向的文档时会按完整 XSLT 解析，外部文件可以有自己的 `<?xml?>`、`<!DOCTYPE>`/实体声明、扩展命名空间、`msxsl:script`、`document()` 调用等——这些原本因位置限制无法在注入点原位写入的内容都可在外部文件里带上。原文的外部示例文件输出 `Hello from the external transformation`，证明外部文档被加载并参与转换。
- **href 的来源**：外部文件可以是之前上传到服务器的任意扩展名文件（只要内容是良构 XML），也可以是攻击者服务器上的 URL（由解析器的 resolver 支持 file/http/UNC 等协议）；原文明确这两种来源都可行。
- **include 与 import 的差别**：`xsl:include` 可出现在 `xsl:stylesheet` 的子元素位置（放在注入的 `</xsl:template>` 之后即可）；`xsl:import` 必须是 `xsl:stylesheet` 的第一个子元素，对「模板中部注入」这种布局约束更严，原文因此以 include 为主、并指出 import 的位置限制。
- **为什么成立**：XSLT 的模块化机制（include/import）被设计为把外部样式表拉进来合并执行，而注入者一旦能让自己的文档成为被加载的样式表，就能把任何顶层攻击面「搬」到外部文档里，绕过原文档对注入点位置的限制。

## 触发条件

- 存在 XSLT 注入，但注入点位于已有样式表的中间（如 `xsl:template` 内部、属性值中），无法直接放 DOCTYPE/顶层元素。
- 目标处理器支持 `xsl:include`（XSLT 1.0 均可）且允许包含外部文档：`href` 指向本地路径/已上传文件/远程 URL/UNC，解析器 resolver 未被禁用。
- 攻击者能把外部样式表放到目标可读的位置：上传一个任意扩展名的 XML 文件，或让目标能够访问攻击者控制的 URL。
- 整份注入后的样式表必须是良构 XML（注入片段需要正确闭合标签）。

## 利用步骤

1. 确认 XSLT 注入点及位置：若在模板中部，先试闭合标签恢复良构。
2. 注入载荷闭合模板、插入 include、重开模板：
   `</xsl:template><xsl:include href="external_transform.xslt"/><xsl:template name="a">`
3. 制作 `external_transform.xslt`：把所需攻击放进外部文档——可以是普通转换模板、带 DOCTYPE 外部实体的 XXE 读文件/端口扫描、`msxsl:script` C# 等（见关联卡）。
4. 投递外部文档：上传到目标服务器可读路径并用相对/绝对路径作为 href；或托管在攻击者 HTTP 服务器上、href 用 URL（需目标出网）。
5. 提交后，处理器加载外部样式表执行；响应中出现外部模板的输出（原文为 `Hello from the external transformation`）或命令输出/文件内容。
6. `xsl:include` 同样可用于数据窃取与端口扫描：外部文档里放 `document()` 或外部实体即可。

## PoC

注入点原样式表片段（假设只能控制 `Your Company Name Here`）：

```xml
<xsl:template match="/fruits">
  Your Company Name Here
  Fruits:
  ...
</xsl:template>
<xsl:include href="external_transform.xslt"/>
```

注入载荷：

```xml
</xsl:template><xsl:include href="external_transform.xslt"/><xsl:template name="a">
```

外部样式表 `external_transform.xslt`（示例；可换成 XXE/msxsl:script 载荷）：

```xml
<?xml version="1.0" encoding="utf-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:template match="/">
   Hello from the external transformation
  </xsl:template>
</xsl:stylesheet>
```

转换结果为：`Hello from the external transformation`。

## 变体与关联

- 外部样式表可承载的攻击：XXE 外部实体读文件/端口扫描 [[web-generic-xxe-xslt-stylesheet-external-entity-file-read-port-scan]]；`document()` 读 XML 文件/SSRF [[web-generic-xxe-xslt-document-function-file-read-ssrf-port-scan]]；`msxsl:script` C# 命令执行 [[web-generic-xslt-injection-msxsl-script-csharp-embedded-rce]]。
- 同一 XSLT 注入面的解析器枚举与 RCE 链见 [[web-generic-xslt-injection-saxon-parser-enum-rce]]。
- 边界：处理器若禁用了外部文档加载（resolver 置空、访问控制白名单）或 href 仅允许受控目录，则 include 失败；如果攻击者本来就能提供整份 XSLT 样式表（如上传 XSLT），无需本绕过直接构造完整文档即可；`xsl:import` 需为 `xsl:stylesheet` 首个子元素，不适合该中部注入布局。原文未给出受影响版本号。

## 检测与防御

- 检测：XSLT 输入/上传文件中匹配 `</xsl:template>`、`<xsl:include`、`<xsl:import`、`href=` 等字符串；监控转换过程中对非业务路径文件的读取与对外部 URL 的请求；关注报错中的外部样式表路径。
- 防御：不接受用户可控 XSLT（固定样式表 + 数据 XML 分离）；若必须动态生成，使用模板引擎参数化而非字符串拼接，并对拼接结果做 XML 良构与白名单校验；禁用 XSLT 外部文档解析（清空 `XmlResolver`、拒绝 href 指向外部/上传目录）；对上传目录做 XML 内容检测与重命名隔离，禁止转换器访问；限制转换器出网。
