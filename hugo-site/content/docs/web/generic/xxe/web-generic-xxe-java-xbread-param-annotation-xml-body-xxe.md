---
id: web-generic-xxe-java-xbread-param-annotation-xml-body-xxe
title: Java 参数注解 @XBRead 把请求参数当 XML 解析并回显：DOCTYPE 外部实体读 file:///flag、file:/// 列目录找 flag 文件名
type: scenario
domain: web
path: web/generic/xxe
technique: java-xbread-param-annotation-xml-parse-doctype-xxe
tags:
- xxe
- java
- xbread
- xml
- file-read
- directory-listing
- doctype
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1396
  verified_at: '2026-12-19T22:47:18+08:00'
  notes: 已对照原文与截图核对 @XBRead 参数 XML 解析回显与两段 XXE PoC；原文未给框架/解析器类名与受影响版本，confidence=medium 保留
url: /docs/web/generic/xxe/web-generic-xxe-java-xbread-param-annotation-xml-body-xxe/
draft: false
kb_aliases:
- '@XBRead XXE'
- XBRead 参数注解 XML 解析
- Java 控制器参数 XML 绑定 XXE
- file 协议列根目录找 flag 文件名
- 回显型 XXE 读文件
---

## 一句话结论

Java Web 控制器的方法参数用 `@XBRead` 这类参数级 XML 注解时，框架会把该请求参数当作 XML 解析成对象；若底层解析器不禁 DOCTYPE，提交带外部实体的 XML（`<!ENTITY xxe SYSTEM "file:///flag">` 并在元素中引用 `&xxe;`）即可读任意文件，解析出的字段又会被回显到响应里。不知道文件名时先把 SYSTEM 改成 `file:///` 列出根目录、从目录项里找到 flag 文件名，再发第二发读取。

## 原理

- **注解语义**：源码里方法参数标注 `@XBRead`，表示这个参数不是普通表单字段，而是把参数内容按 XML 解析/反序列化为方法参数对象（原文读源码发现解析参数用了 `@XBRead`，可解析 XML 并回显）。
- **外部实体未禁用**：底层 XML 解析器允许 DTD 声明。DOCTYPE 中 `<!ENTITY xxe SYSTEM "file:///flag">` 的 SYSTEM 标识符被解析器当作 URL 打开，实体引用 `&xxe;` 被替换为文件内容。
- **带内回显**：解析出的对象字段（如 `name` 的值）被框架写回 HTTP 响应，攻击者直接在响应里读到实体替换后的文件内容，不需要 OOB。
- **目录枚举**：把实体 SYSTEM 改成 `file:///`，Java 的 file URL 处理会把根目录条目列表作为实体值返回并回显；从目录清单中找到 flag 文件名后再读该文件即可。
- **为什么成立**：XML 规范要求解析器展开 DTD 中的外部实体；应用只关心"参数被解析成对象"，没有关闭 DOCTYPE/外部实体；回显让实体值原样输出。
- **边界**：解析器禁用 DOCTYPE、禁用外部实体、或响应不回显字段时该带内打法失效，需改盲 XXE OOB/报错外带。原文未给框架与底层解析器类名，具体注解类实现按原文描述记，confidence 记 medium。

## 触发条件

- Java Web 应用控制器方法参数带 `@XBRead`（或同类参数级 XML 绑定注解）；
- 参数 XML 内容由攻击者完全控制；
- 解析结果字段被回显到响应；
- 底层 XML 解析器未禁用 DOCTYPE / 外部实体。

## 利用步骤

1. 审计源码与接口，找到带 `@XBRead` 的参数入口（或其他把参数内容当 XML 解析的入口）。
2. 构造 DOCTYPE 外部实体 XML，把实体指向 `file:///flag` 并在元素里引用 `&xxe;`。
3. 把该 XML 作为对应参数的值提交，从响应里读取实体回显内容。
4. 不知道文件名时，先发 `SYSTEM "file:///"` 列出根目录，从回显清单找 flag 文件名，再发第二发读该文件。

## PoC

```xml
<?xml version="1.0" encoding="ISO-8859-1"?>
<!DOCTYPE name [
  <!ELEMENT name ANY >
  <!ENTITY xxe SYSTEM "file:///flag" >
]>
<name>&xxe;</name>
```

列目录变体（寻找文件名）：

```xml
<?xml version="1.0" encoding="ISO-8859-1"?>
<!DOCTYPE name [
  <!ELEMENT name ANY >
  <!ENTITY xxe SYSTEM "file:///" >
]>
<name>&xxe;</name>
```

## 变体与关联

- [[web-generic-xxe-java-netdoc-file-directory-listing]]：Java 私有 `netdoc:` 协议列目录/读文件，`file:///` 列目录受限时的替代。
- [[web-generic-xxe-java-parser-api-audit-seven-sinks]]：从源码审计 Java XML 解析 sink。
- [[web-generic-xxe-java-ftp-oob-jdk-version]]、[[web-generic-xxe-java-jar-local-dtd-error-based-file-read]]：不回显时的 OOB / 报错外带变体。
- [[web-generic-xxe-crmeb-java-wechat-webhook-saxreader]]：同类 Java 框架 XML 解析入口的 XXE 卡。
- 变体：盲 XXE（外部参数实体 + HTTP/FTP 外带）；UTF-16 等编码绕过；使用 `jar:` 读本地 jar。

## 检测与防御

- 修复：解析器禁用 DOCTYPE，如 `setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`，并关闭外部普通/参数实体（`external-general-entities`、`external-parameter-entities` 置 false）与 XInclude。
- 审计：全局搜 `@XBRead` 及同类 XML 参数绑定注解/注解处理器，确认其底层解析器工厂的安全开关。
- 检测：请求体出现 `<!DOCTYPE`、`<!ENTITY`、`SYSTEM`、`file://` 时告警；出站 HTTP/FTP 回连告警。
