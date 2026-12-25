---
id: web-generic-xxe-python-lxml-default-xmlparser-objectify-etree-file-read
title: Python lxml 默认 XMLParser 即 XXE：etree.parse/objectify.parse(filename) 与 objectify.fromstring 不传 resolve_entities=False 时，内部 DTD 的外部实体 SYSTEM file:// 被展开读文件；修复 XMLParser(resolve_entities=False)（objectify 属性访问会受影响）或换 expat
type: scenario
domain: web
path: web/generic/xxe
technique: python-lxml-default-xmlparser-objectify-etree-xxe-file-read
tags:
- xxe
- lxml
- python
- objectify
- etree
- external-entity
- file-read
- xml
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1451
  verified_at: '2026-12-21T03:15:12+08:00'
  notes: 已对照原文核对：lxml.objectify.parse(filename)+root.short_description.__str__()、etree.parse(filename)、objectify.fromstring(xml) 三段代码与 payload <!DOCTYPE ent [<!ENTITY ent SYSTEM "file:///etc/passwd">]><b>&ent;</b> 均与原文一致；修复 XMLParser(resolve_entities=False) 及 objectify 属性取值受影响改 etree.QName(elt.tag).localname 遍历、expat 替代均来自原文。原文为代码审计式发现、无利用回显截图，未验证点：实际回显需业务输出节点文本。dedup 判定与 Flask load_dtd/resolve_entities 显式参数卡为同 sink 不同 API 形态及修复细节，并列保留成立；原文无版本号，affected_versions 留空正确。
url: /docs/web/generic/xxe/web-generic-xxe-python-lxml-default-xmlparser-objectify-etree-file-read/
draft: false
kb_aliases:
- lxml 默认 XXE
- lxml.objectify.parse XXE
- etree.parse 默认 resolve_entities=True
- objectify.fromstring 外部实体
- Python lxml 默认 parser 外部实体 file://
- lxml XXE 修复 resolve_entities=False
---

## 一句话结论

Python 的 lxml 在 `etree.parse(filename)`、`lxml.objectify.parse(filename)`、`objectify.fromstring(xml)` 不传自定义 parser 时用的是默认 `XMLParser`（`resolve_entities` 默认 True）：文档内部 DTD 里声明的外部实体 `<!ENTITY ent SYSTEM "file:///etc/passwd">` 会在解析时被读出并代入节点文本，构成 XXE 任意文件读取；修复是显式 `etree.XMLParser(resolve_entities=False)`（objectify 的属性式取值会因此出问题，需改遍历取值）或改用默认不展开外部实体的标准库 expat。

## 原理

- 漏洞代码形态（原文审计到的内部产品代码，三种都中招）：
  ```python
  import lxml.objectify
  ioco = lxml.objectify.parse(filename)     # 默认 parser：resolve_entities 默认 True
  root = ioco.getroot()
  jioc['short_description'] = root.short_description.__str__()
  ```
  ```python
  from lxml import etree
  tree = etree.parse(filename)              # 同理
  ```
  ```python
  xml = '''<!DOCTYPE ent [<!ENTITY ent SYSTEM "file:///etc/passwd">]><b>&ent;</b>'''
  a = objectify.fromstring(xml)             # 默认 parser 解析即触发
  print a
  ```
- **为什么默认就中招**：lxml 的 `XMLParser` 默认 `resolve_entities=True`（`load_dtd` 默认 False 不影响——外部实体声明写在**文档内部**的 DTD 子集 `<!DOCTYPE ent [ ... ]>` 里，不需要加载外部 DTD）；`resolve_entities=True` 时解析器按 `SYSTEM "file://..."` 读取文件并把内容替换进 `&ent;` 所在文本节点。`objectify.fromstring(xml)` 后 `print a` 直接把替换后的文本打印出来；`parse(filename)` 场景则看业务是否把节点文本输出。
- 攻击者可控的是 filename 指向的 XML 文件内容 / XML 字符串（如上传或导入的 `.ioc` 等 XML）。`objectify`、`etree` 两条 API 行为一致。
- 根因是「默认安全假设」错误：lxml 默认解析实体（上游 launchpad bug 1742885 有讨论；官方建议 defusedxml 或 `resolve_entities=False`）。
- **修复与坑**：`parser = etree.XMLParser(resolve_entities=False)` 传给 `lxml.objectify.parse(filename, parser)` 可防 XXE，但原文实测改完出现「莫名其妙的 bug」——实体不再展开，objectify 的属性式访问（`root.short_description.__str__()`）拿不到文本；原文改为遍历 `ioco.getroot()`，用 `etree.QName(elt.tag).localname` 作 key 取 `elt.text`。另一条路是用 `xml.parsers.expat` 自己写 StartElement/EndElement/CharacterData 回调（expat 默认不解析外部实体）。

## 触发条件

- Python 服务/工具用 lxml（etree 或 objectify）解析攻击者可控的 XML 文件或字符串，且 `parse`/`fromstring` 未显式传 `XMLParser(resolve_entities=False)` 或 defusedxml 封装；
- XML 可以带 DOCTYPE（内部 DTD 子集声明外部实体）；
- 业务把节点文本回显/打印（有回显读文件）或解析结果落入响应/日志；
- 目标文件对运行进程可读（`/etc/passwd`、配置、flag 等）。

## 利用步骤

1. 找到接受 XML（文件或字符串）并用 lxml 解析的代码路径，确认没有 `resolve_entities=False`（例如导入 `.ioc` 等 XML 文件的功能）。
2. 构造带内部 DTD 外部实体的 XML：`<!DOCTYPE ent [<!ENTITY ent SYSTEM "file:///etc/passwd">]><b>&ent;</b>`。
3. 让业务解析并输出该节点（有回显）→ 响应/输出中读文件内容；换路径读其它文件。
4. 无回显时改用外部参数实体 + 外部 DTD 外带（OOB），或借错误信息回显。
5. 审计侧验证：全局搜 `lxml.objectify.parse(`、`etree.parse(`、`fromstring(` 是否带 `XMLParser(resolve_entities=False)`。

## PoC

```python
# 原文 PoC（objectify.fromstring + 默认 parser）
xml = '''
    <!DOCTYPE ent [
    <!ENTITY ent SYSTEM "file:///etc/passwd">
    ]>
    <b>&ent;</b>
    '''
from lxml import objectify
a = objectify.fromstring(xml)
print a
```

```python
# 原文修复：显式 resolve_entities=False
from lxml import etree
parser = etree.XMLParser(resolve_entities=False)
ioco = lxml.objectify.parse(filename, parser)
```

## 变体与关联

- 同 sink 既有卡 [[web-generic-xxe-flask-lxml-loaddtd-resolve-entities-file-read]]：Flask 路由 + 显式 `XMLParser(load_dtd=True, resolve_entities=True)` + 节点文本回显；本卡是**默认 parser**（不传 XMLParser，resolve_entities 默认 True）下的 `etree.parse` / `objectify.parse(filename)` / `objectify.fromstring`，并给出修复细节（resolve_entities=False 后 objectify 属性访问出问题）与 expat 替代。
- 关联 [[web-generic-xxe-lxml-config-xml-pollution]]（lxml XXE + 属性污染写配置的应用链）。
- 变体：`defusedxml` 的 parse 系列封装；`no_network=True`（默认）只禁网络，不挡 `file://`；只有加载外部 DTD 时才需要 `load_dtd=True`。
- 边界：显式 `XMLParser(resolve_entities=False)`、defusedxml、或改用 expat 等默认不解析外部实体的库时不成立；XML 不允许出现 DOCTYPE 时也不成立。

## 检测与防御

- 防御：lxml 解析统一用 `etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)` 或 `defusedxml`；或改用标准库 expat（默认不展开外部实体）。注意 `resolve_entities=False` 后 objectify 属性取值可能失效，需按原文改成 `etree.QName(elt.tag).localname` 遍历。
- 检测：请求体/上传文件出现 `<!DOCTYPE`、`<!ENTITY`、`SYSTEM "file:`；日志/响应出现本不应出现的文件内容或 `file:///` 路径；解析异常信息里带出本地路径。
