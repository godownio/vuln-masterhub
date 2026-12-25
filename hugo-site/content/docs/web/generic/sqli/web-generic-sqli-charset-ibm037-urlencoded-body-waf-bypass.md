---
id: web-generic-sqli-charset-ibm037-urlencoded-body-waf-bypass
title: urlencoded 请求体按 Content-Type 声明的 IBM037 编码：WAF 按 ASCII/UTF-8 匹配不到 SQL 关键字，Django/uWSGI 按 charset 解码还原注入
type: scenario
domain: web
path: web/generic/sqli
technique: charset-ibm037-ebcdic-urlencoded-body-waf-bypass
tags:
- web
- sqli
- waf-bypass
- charset
- ebcdic
- ibm037
- django
- uwsgi
- parser-differential
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1054
  verified_at: '2026-12-10T21:48:33+08:00'
  notes: 已对照原文与图21/23核对：Content-Type 为 application/x-www-form-urlencoded;charset=ibm037，响应返回 flag；正文截图为明文编辑态无字节级证据，confidence 维持 medium。修正：后端归属改为 Django 栈（原文称 uWSGI，同请求截图响应头 WSGIServer/0.2 CPython/3.13.2）；删除 PHP5 支持表述（所引公开研究实测 Apache-PHP5、IIS+PHP7.1 不支持）；补充 Django>=5.0 对 urlencoded 非 UTF-8 charset 直接 BadRequest 的版本边界（核对 5.0.0/5.0.14/5.1.6/6.0.1 源码，4.2.19 无此检查，PoC 的 cp037 整体编码在 4.2 可解析）。未验证点：未对真实 Django<=4.2 实例复现请求。
url: /docs/web/generic/sqli/web-generic-sqli-charset-ibm037-urlencoded-body-waf-bypass/
draft: false
kb_aliases:
- charset=ibm037 绕过 WAF
- EBCDIC 编码请求体绕过
- Content-Type charset 编码绕过
- IBM037 SQL 注入
- uWSGI/Django 字符集解析差异
- 编码导致的 WAF 绕过
---

## 一句话结论

当前置 WAF 只按 ASCII/UTF-8 检查请求体时，把 `application/x-www-form-urlencoded` 的整个请求体按 IBM037（EBCDIC）编码、并在 Content-Type 中声明 `charset=ibm037`：WAF 看到的字节流不含 `union`/`select`/引号/`--` 等 ASCII 关键字；后端 Django 栈（原文称 uWSGI；同请求截图响应头为 WSGIServer/0.2 CPython/3.13.2，即 wsgiref/Django runserver）按声明字符集解码 body，还原出与明文一致的参数值，SQL 注入照常进入业务查询。

## 原理

- **urlencoded body 的字符集来自 Content-Type**：`application/x-www-form-urlencoded;charset=xxx` 中的 charset 参数告知服务端如何解码 body。Django（≤4.2）的 `HttpRequest` 会把该参数解析进 `content_params`，解析 POST 时以该编码整体解码 body 后再解析键值（`QueryDict(self.body, encoding=self._encoding)`，先 `query_string.decode(encoding)`）；JVM/ASPX 等栈也有各自对声明字符集的支持（PHP 系公开测试不支持 IBM 码页）。
- **IBM037 是单字节 EBCDIC 编码**：ASCII 字母与符号映射到完全不同的字节值（EBCDIC 小写字母集中在 0x81-0xA9，引号、`-`、空格等也都不同于 ASCII），因此 WAF 的 `union\s+select`、`select`、引号、注释符等正则/关键字匹配在原始字节上一个都不命中；直接发送原始 EBCDIC 字节时长度与明文一致，percent-encoded 形式（%96%A4%A3...）则按 %XX 膨胀，Content-Length 均需按实际字节数修正。
- **后端解码还原**：后端按声明的 charset 解码后得到与明文完全一致的参数值，WAF 与业务层对同一字节流的「理解」不同（parser differential），注入原样执行。
- **可正常识别 IBM 系编码的栈**：公开研究给出 Nginx+uWSGI-Django(Python2/3)、Tomcat/JSP、IIS+ASPX 等栈可按声明 charset 解码 IBM037/IBM500/cp875/IBM1026 等（Apache-PHP5、IIS+PHP7.1 实测不支持）；这正是「编码导致 WAF 失效」的一类通用手法。
- **适用前提是 WAF 不按 charset 归一化**：若 WAF 会先按声明字符集解码再匹配，或直接拒绝非常用 charset，则本手法失效。

## 触发条件

- 请求链路上的 WAF/代理对 body 做 ASCII/UTF-8 关键字匹配，不按 Content-Type 声明解码，或对未知字符集直接放行；
- 后端表单解析器支持并信任 Content-Type 的 charset 参数（Django≤4.2、Tomcat/JSP、IIS+ASPX 等栈；Django≥5.0 对 urlencoded 非 UTF-8 charset 直接 400）；
- 攻击者可控制完整原始请求（Burp/脚本），能修改 Content-Type 并重新编码 body；
- 注入点参数位于 body（urlencoded），且后端在解码后才拼入 SQL。

## 利用步骤

1. 用明文 payload 确认 WAF 拦截（403/连接重置/自定义拦截页）。
2. 把请求改为 `Content-Type: application/x-www-form-urlencoded;charset=ibm037`。
3. 将整个 body 按 IBM037 编码后发送（Python `body.encode('cp037')`；Burp Repeater 用 Change body encoding 选 IBM037；同步修正 Content-Length）；也可把参数名/值分别 cp037 编码后 percent-encode、保留 ASCII 的 `=` 与 `&` 分隔符（公开研究示例形态 `%96%A4%A3%97%A4%A3=%F1...`），两种形态在 Django≤4.2 均可解析。
4. 后端解码还原参数并执行注入；用时间盲注或响应差异确认 payload 已到达数据库（本例最终返回注入查询的结果/flag）。

## PoC

```python
import urllib.parse, requests

payload = "' union select 1,2,3-- "          # 实际场景中可替换为需要满足返回校验的 quine payload
body = urllib.parse.urlencode({"username": "admin", "password": payload})
r = requests.post(
    "http://target/flag/",
    data=body.encode("cp037"),               # 按 IBM037(EBCDIC) 编码整个 body；Django≤4.2 会先用声明字符集整体解码 body
    headers={"Content-Type": "application/x-www-form-urlencoded;charset=ibm037"},
)
print(r.status_code, r.text)
# 注意：Django≥5.0 对 urlencoded 声明非 UTF-8 charset 直接 BadRequest，此 PoC 仅适用于旧版 Django 或其他支持栈
```

```text
# 原始报文形态（body 为 IBM037 字节，此处以占位示意）
POST /flag/ HTTP/1.1
Content-Type: application/x-www-form-urlencoded;charset=ibm037
Content-Length: <按编码后字节数>

<IBM037 编码后的 username=admin&password=...>
```

```text
# 对照：同一 payload 以明文 ASCII 提交时被 WAF 拦截；按 charset 编码后请求到达后端并返回注入结果
```

## 变体与关联

- 同题另一种 WAF 绕过：同一 multipart part 写两条 Content-Disposition，让 Go WAF 把字段当文件跳过检查、Django 当表单字段收下，见 [[web-generic-sqli-duplicate-content-disposition-multipart-parser-differential]]。
- Jetty 的 multipart `_charset_` 字段用 ibm037 解码后续字段（不同服务端、不同字段机制），见 [[web-java-component-jetty-parser-differential-waf-bypass-pathparam-multipart]]。
- 变体：其他 EBCDIC 编码（IBM500、cp875、IBM1026、IBM273 等）；multipart 场景可尝试 `_charset_` 字段或 Content-Type charset 参数；UTF-16/UTF-32 等宽字符编码可制造类似的字节层差异。
- 关联注入内容侧：本例投递的是需满足「返回密码等于提交值」校验的 SQLite quine，见 [[web-generic-sqli-sqlite-replace-char-quine-raw-assert]]。
- 边界：后端不支持该 charset、WAF 按声明解码后再匹配、或 WAF 拒绝非 UTF-8 body 时失效；Django≥5.0（实测 5.0.0/5.0.14/5.1.6/6.0.1 源码）对 urlencoded 声明非 UTF-8 charset 直接返回 BadRequest，urlencoded 变体仅适用于 Django≤4.2（实测 4.2.19 无此检查）及 Tomcat/JSP、IIS+ASPX 等栈。

## 检测与防御

- 防御：WAF 对非常用/未知 charset 直接拒绝，或先按声明字符集归一化为 UTF-8 再匹配；统一 WAF 与后端的解析器/字符集处理；业务层参数化查询，杜绝拼接；Django≥5.0 已内置拒绝 urlencoded 非 UTF-8 charset（RFC 1866），升级框架即可阻断该 urlencoded 变体。
- 检测：访问日志中出现 `charset=ibm037` 等 EBCDIC/非常用字符集、body 含大量非 ASCII 高位字节而 Content-Type 声称表单编码的请求；对同一参数在短时间内先被拦截后放行的行为做关联告警。
