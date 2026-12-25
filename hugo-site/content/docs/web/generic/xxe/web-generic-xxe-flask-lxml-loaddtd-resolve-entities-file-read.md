---
id: web-generic-xxe-flask-lxml-loaddtd-resolve-entities-file-read
title: Flask + lxml XMLParser(load_dtd/resolve_entities) 解析用户 xml 参数：外部实体 file:// 有回显读取
type: scenario
domain: web
path: web/generic/xxe
technique: xxe-lxml-loaddtd-resolve-entities-inband-file-read
tags:
- xxe
- lxml
- python
- flask
- xml
- external-entity
- file-read
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-11'
verification:
  verified_by: V1059
  verified_at: '2026-12-11T02:51:52+08:00'
  notes: 已对照原文核对：/xml接收form参数xml，etree.XMLParser(load_dtd=True,resolve_entities=True)，root.find('name').text回显，file:///flag实体PoC与原文逐字一致；与lxml配置污染卡(注入点分离)、dom4j卡(Java)均不同链，保留；CTF题无版本信息
url: /docs/web/generic/xxe/web-generic-xxe-flask-lxml-loaddtd-resolve-entities-file-read/
draft: false
kb_aliases:
- lxml XXE
- Flask lxml 实体注入
- load_dtd=True resolve_entities=True
- etree.fromstring XXE
- Python XXE 文件读取
---

## 一句话结论

Flask 路由把请求表单里的 `xml` 字符串直接交给 `lxml.etree.fromstring`，且解析器显式使用 `XMLParser(load_dtd=True, resolve_entities=True)` 时，攻击者在 DOCTYPE 中声明 `SYSTEM "file:///flag"` 的外部实体并在业务读取的节点中引用（`<name>&xxe;</name>`），解析阶段就会把本地文件内容代入节点文本，随接口响应回显，形成有回显的 XXE 任意文件读取。

## 原理

- **lxml 的实体解析**：`lxml.etree.XMLParser` 的 `resolve_entities` 控制是否把实体引用替换为实体内容；`load_dtd` 控制是否加载外部 DTD。两者开启（或按默认允许）时，DOCTYPE 中声明的外部实体 `<!ENTITY xxe SYSTEM "file:///flag">` 会在解析时被读取并替换进文档树。
- **有回显的取值路径**：业务代码用 `root.find('name').text` 返回指定节点的文本；攻击者把实体引用放在 `<name>` 内，节点文本即文件内容，接口直接把 `name` 返回给请求方。
- **为什么 file:// 可行**：lxml 底层 libxml2 支持 `file://`、`http://` 等 URI 作为实体值；即使 `no_network=True` 只禁网络，`file://` 读取本地文件仍有效。读取权限取决于 Web 进程用户。
- **入口条件**：解析的 XML 完全来自请求（`request.form.get('xml')`），没有任何 DTD/实体禁用、白名单校验或 `defusedxml` 封装；`etree.XMLParser(load_dtd=True, resolve_entities=True)` 是显式的“不安全默认”写法。
- **与 OOB 的区别**：本例结果随业务响应返回，属于 in-band XXE；若目标不回显节点，可改用参数实体 + 外部 DTD 把内容外带到攻击者服务器。

## 触发条件

- Web 应用（本例 Flask）接收用户 XML 并交给 lxml 解析，解析器开启 `resolve_entities`（lxml 默认即为 True）或显式 `load_dtd=True, resolve_entities=True`。
- 业务会读取并返回 XML 中某个节点的文本（或错误信息中带出节点内容），形成回显通道。
- 目标文件对 Web 进程可读（如 `/flag`、`/etc/passwd`、配置文件）。
- 未使用 `defusedxml` 等安全封装，也未禁用 DOCTYPE/外部实体。

## 利用步骤

1. 确认接口接收 XML（表单参数或 `Content-Type: application/xml`），发送合法 XML 观察返回结构，确定哪个节点会被回显。
2. 构造带内部 DTD 的 XML：声明外部实体指向目标文件，在回显节点中引用该实体。
3. URL 编码后以表单 `xml=...` 提交（或直接作为请求体），解析器读取文件并把内容代入节点。
4. 从响应中读取文件内容；替换 `file:///flag` 为其他路径读取更多文件。
5. 无回显时改用参数实体 + 外部 DTD 外带（或 `error-based` 思路），见关联卡。

## PoC

原始 XML：

```xml
<!DOCTYPE test [
    <!ENTITY xxe SYSTEM "file:///flag">
]>
<root>
    <name>&xxe;</name>
</root>
```

URL 编码后提交：

```http
POST /xml HTTP/1.1
Host: target:8080
Content-Type: application/x-www-form-urlencoded

xml=%3c%21%44%4f%43%54%59%50%45%20%74%65%73%74%20%5b%0d%0a%20%20%20%20%3c%21%45%4e%54%49%54%59%20%78%78%65%20%53%59%53%54%45%4d%20%22%66%69%6c%65%3a%2f%2f%2f%66%6c%61%67%22%3e%0d%0a%5d%3e%0d%0a%3c%72%6f%6f%74%3e%0d%0a%20%20%20%20%3c%6e%61%6d%65%3e%26%78%78%65%3b%3c%2f%6e%61%6d%65%3e%0d%0a%3c%2f%72%6f%6f%74%3e
```

响应中 `<name>` 对应的返回值即 `/flag` 内容。

## 变体与关联

- 变体：`file:///etc/passwd`、`file:///proc/self/environ` 或应用配置文件；`http://` 实体可做 SSRF（需 `no_network=False`）。
- 变体：无回显时用参数实体把文件内容拼进外部 DTD 的 URL 外带；`jar:`/`ftp:` 等协议依解析器支持情况。
- 变体：PHP/libxml 需 `LIBXML_NOENT` 才会替换实体，与 lxml 的开关名不同，排查时按语言区分。
- 关联：Java DocumentBuilder 默认不安全解析的通用 XXE 卡；lxml 配置被属性污染后再触发的 XXE 卡（注入点分离）；XXE OOB 外带与 error-based 卡。
- 边界：`resolve_entities=False`、`load_dtd=False` 且未启用实体替换、使用 `defusedxml`、或解析的是非 XML 数据时，本链不成立。

## 检测与防御

- 检测：请求体出现 `<!DOCTYPE`、`<!ENTITY`、`SYSTEM`、`file://`；响应中包含本不应出现在 XML 里的文件内容（如 `root:x:`）；解析错误信息中带出本地路径。
- 防御：使用 `defusedxml` 解析不可信 XML；或显式 `XMLParser(resolve_entities=False, load_dtd=False, no_network=True)`，并禁用 DOCTYPE。
- 加固：对 XML 做结构校验与大小限制；解析服务最小权限运行，flag/密钥文件不可被 Web 进程读取。
- 响应：排查历史请求中的实体声明与异常文件读取日志，轮换可能被读取的配置/密钥。
