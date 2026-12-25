---
id: web-generic-xxe-json-content-type-switch-local-dtd-docbookx-error-read
title: JSON 接口改 Content-Type 为 application/xml 触发 XML 解析：file:// 受限的盲 XXE 用本地 DTD（docbookx.dtd/ISOamso）报错回显读文件
type: scenario
domain: web
path: web/generic/xxe
technique: xxe-content-type-switch-json-to-xml-local-dtd-error-read
tags:
- xxe
- blind-xxe
- content-type
- local-dtd
- error-based
- file-read
- flask
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1305
  verified_at: '2026-12-15T18:58:44+08:00'
  notes: 已对照原文与7张图核对：JSON 接口 Content-Type 改 application/xml 后响应 Start tag expected 证明切到 XML 解析器（img/03）、file:///flag 存在性报错差异（No result found vs Failure to process entity）、本地 docbookx.dtd ISOamso 重定义报错回显 Invalid URI 均与原文一致；flag 字面量在卡内以 <文件内容> 占位。原文未明确受影响版本，--clear 不设；无 sources 字段，无竞赛名称。未实测复现。
url: /docs/web/generic/xxe/web-generic-xxe-json-content-type-switch-local-dtd-docbookx-error-read/
draft: false
kb_aliases:
- Content-Type 切 XML 触发 XXE
- JSON 接口 XXE
- application/xml 绕过 JSON 限制
- docbookx.dtd ISOamso
- 报错回显盲 XXE
---

## 一句话结论

一个只收 JSON（`Content-Type: application/json`、后端 `json.loads`）的 `/api/search` 接口，把请求头改成 `Content-Type: application/xml` 后服务端改走 XML 解析器（返回 `Start tag expected, '<' not found` 证明在按 XML 解析），从而可注入 DOCTYPE 外部实体；当外带被限制、只能 `file://` 时，先用「实体文件存在/不存在」的报错差异确认 `/flag` 可读，再用系统自带 `/usr/share/yelp/dtd/docbookx.dtd`（GNOME，实体 `ISOamso`）重定义参数实体触发报错，把 `file:///flag` 的内容带进错误信息读出。

## 原理

- 入口切换：接口按 `Content-Type` 选择解析器——JSON 时 `json.loads`，请求头改为 `application/xml` 后进入 XML 解析器（原文响应报 `Start tag expected, '<' not found, line 1, column 1`，证明其在用 XML 解析器解析 body）。这是绕过「只做 JSON 校验」的 XXE 入口。
- 报错差异（存在性 oracle）：提交 `<!DOCTYPE message[<!ELEMENT message (#PCDATA)><!ENTITY test SYSTEM "file:///flag" >]><message>&test;</message>`，文件存在时页面返回 `No result found`；文件不存在时返回 `Failure to process entity test, line 4, column 7`。据此确认 `file:///flag` 存在且解析器解析 SYSTEM 外部实体。
- 限制：只支持 `file` 协议，不能把数据外带到攻击者服务器（无出网/协议受限），需走错误回显通道。
- 本地 DTD 报错回显：`<!ENTITY % local_dtd SYSTEM "file:///usr/share/yelp/dtd/docbookx.dtd">` 加载 GNOME 桌面环境自带的 docbookx.dtd（其中有参数实体 `ISOamso`），在 DOCTYPE 内部子集里先重定义 `%ISOamso;`（同名实体第一次定义生效）：其中 `%file;` 读 `file:///flag`，`%eval;` 再定义一个指向不存在路径 `file:///nonexistent/%file;` 的 `%error;` 实体并引用它，解析器抛 `Invalid URI: file:///nonexistent/<flag 内容>`，错误信息经响应回显即带出文件内容。

## 触发条件

- 应用/接口按 `Content-Type` 逃逸或原本支持 XML 解析，且解析器允许 DOCTYPE 与外部/参数实体。
- 外带通道受限（只允许 file 协议或无出网）。
- 解析错误信息会返回给客户端（含实体展开失败、URI 错误等）。
- 目标系统存在已知本地 DTD（GNOME 的 `/usr/share/yelp/dtd/docbookx.dtd` 等，可用 dtd-finder 清单枚举）。

## 利用步骤

1. 把原 JSON 请求的 `Content-Type` 改成 `application/xml`，body 放最小 XML，看响应是否变成 XML 解析器报错。
2. 用 `<!ENTITY test SYSTEM "file:///flag">` + `&test;` 试探文件是否存在（存在→正常结果/`No result found`；不存在→`Failure to process entity ...`）。
3. 构造本地 DTD 重定义 payload（见 PoC），提交 XML。
4. 从响应 `Invalid URI: file:///nonexistent/<内容>, line ...` 中读出文件内容。

## PoC

```xml
<?xml version="1.0" ?>
<!DOCTYPE message [
    <!ENTITY % local_dtd SYSTEM "file:///usr/share/yelp/dtd/docbookx.dtd">
    <!ENTITY % ISOamso '
        <!ENTITY % file SYSTEM "file:///flag">
        <!ENTITY % eval "<!ENTITY &#x25; error SYSTEM 'file:///nonexistent/%file;'>">
        %eval;
        %error;
    '>
    %local_dtd;
]>
```

```text
Invalid URI: file:///nonexistent/<文件内容>, line 4, column 15
```

## 变体与关联

- 本地 DTD 报错回显的通用原理见 [[web-generic-xxe-local-dtd-error-based]]（含 WebSphere `sip-app_1_0.dtd`/`condition` 例子）；Java jar 内本地 DTD 见 [[web-generic-xxe-java-jar-local-dtd-error-based-file-read]]。本卡新增点是「JSON-only 接口改 Content-Type 切 XML 解析器」的入口与 GNOME `docbookx.dtd`/`ISOamso` 这一 DTD/实体名。
- 若允许外带，直接用远程 DTD + 参数实体 OOB；若允许 http 协议也可用 `http://` 外带。
- 其它可用本地 DTD 路径/实体名可查 dtd-finder 清单。

## 检测与防御

- 禁用 DOCTYPE/外部实体（`libxml_disable_entity_loader` / lxml `resolve_entities=False` / defusedxml）；解析器不按 Content-Type 随意切换。
- 不要把解析异常原文返回客户端，统一错误页与脱敏日志。
- 检测：请求 `Content-Type: application/xml` 但 body 标注 JSON；XML 中出现 `local_dtd`、`file:///...dtd`、`&#x25;` 编码；响应报错含 URI/实体名。
