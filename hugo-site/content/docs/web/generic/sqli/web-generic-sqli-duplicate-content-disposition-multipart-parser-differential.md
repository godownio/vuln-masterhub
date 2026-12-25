---
id: web-generic-sqli-duplicate-content-disposition-multipart-parser-differential
title: 同一 part 写两条 Content-Disposition（第一条带 filename）：Go ParseMultipartForm 归为文件不检查、Django 当表单字段收下 SQLi
type: scenario
domain: web
path: web/generic/sqli
technique: duplicate-content-disposition-multipart-parser-differential-waf-bypass
tags:
- web
- sqli
- waf-bypass
- multipart
- parser-differential
- golang
- django
- content-disposition
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1032
  verified_at: '2026-12-10T07:40:39+08:00'
  notes: 已对照原文 supersqli 与图05/06核对：同一 part 连写两条 Content-Disposition（第一条 name=password; filename=password，第二条 name=password），正文为 union select ... RANDOMBLOB 延时注入；Burp 显示 Waiting/3.4s 说明 WAF 放行而后端执行，与卡片原理（Go ParseMultipartForm 见 filename 归入 MultipartForm.File、只遍历 PostForm 的 WAF 看不到正文；Django 取后一条头当表单值）一致。dedup_review 成立：对比 web-generic-sqli-waf-multipart-parser-differential-bypass（boundary 混淆/Content-Type 切换，PoC 不同）及 web-generic-file-upload-multipart-duplicate-filename-waf-aspx-bypass（同用重复头但 sink 是上传后缀），均非同链，独立成卡合理；confidence medium 与 Django 解析行为未逐一验证相符。未验证点：未用 Go+Django 环境复现两条头的取舍行为。无 sources/source_url。
url: /docs/web/generic/sqli/web-generic-sqli-duplicate-content-disposition-multipart-parser-differential/
draft: false
kb_aliases:
- 重复 Content-Disposition 绕 WAF
- multipart 文件字段解析差异
- ParseMultipartForm 绕过
- Go WAF PostForm 绕过
- Django multipart 解析差异
- filename 同名参数覆盖
---

## 一句话结论

前置 Go 反向代理 WAF 用 `r.ParseMultipartForm` 后遍历 `r.PostForm` 检查注入关键字，而同一个 multipart part 里写两条 `Content-Disposition`（第一条 `name="password"; filename="password"`，第二条 `name="password"`）时，Go 的 mime/multipart 因看到 `filename` 把该 part 归入 `MultipartForm.File` 而非 `PostForm`，WAF 看不到正文；后端 Django/WSGI 解析同一 part 时把正文当普通表单字段 `password`，SQL 注入 payload 原样进入业务查询。

## 原理

- two parsers, two views：WAF 层（Go）与业务层（Python/Django）各自实现 multipart 解析，对"一个 part 里有多个 Content-Disposition 头"这种畸形输入的分类结果不同。
- Go `mime/multipart.Reader.ReadForm`：读取 part 头时查找 `Content-Disposition`，若其中带 `filename` 参数，则把 part 视为文件，存入 `Form.File[name]`，**不写入 `Form.Value`**；WAF 只遍历 `r.PostForm`（Value），因此带 filename 的 part 正文完全跳过检测。
- Django/WSGI 侧（如 Python `cgi.FieldStorage`/Django `MultiPartParser`）对重复头的处理不同：它取到了后一条 `Content-Disposition: form-data; name="password"`，把正文当普通字段填入 `request.POST['password']`；两条头顺序/取舍差异决定了"WAF 认为是文件、后端认为是表单值"。
- 于是 WAF 的 SQL 关键字黑名单（`union.*select`、`select`、`--` 等）在真正的注入值上不生效；业务 SQL 拼接（如 `objects.raw("... password='%s'" % password)`）照常执行。
- 该技巧适用于任何"WAF 与后端 multipart 解析器不同"的架构；本例还叠加了 `hotfixPattern = regexp.MustCompile("(?i)(select)")` 这种连 select 都拦的严格规则，只有让参数逃出 WAF 的检查集合才可行。

## 触发条件

- 请求链路上存在独立解析 multipart 的 WAF/代理（本例 Go `ParseMultipartForm` + `r.PostForm` 检查），且后端使用另一套 multipart 解析器（Django/WSGI 等）；
- 后端信任 `request.POST` 中的字段名并拼进 SQL（或存在其他注入/危险操作）；
- 攻击者可手改 multipart 原始报文，在单个 part 内写多条 Content-Disposition（第一条带 filename，第二条不带）；
- WAF 对"文件 part"不做正文检查（常见实现只查表单字段）。

## 利用步骤

1. 确认前端有 WAF/代理且其拦截规则覆盖 `select`/`union` 等（正常参数带 `select` 被 403）。
2. 把注入参数从 urlencoded 改为 multipart，并在同一 part 内构造：
   `Content-Disposition: form-data; name="password"; filename="password";` 换行
   `Content-Disposition: form-data; name="password";` 换行空行 payload。
3. 先放时间盲注 payload 验证后端收到并执行 SQL（如 SQLite `RANDOMBLOB`/`LIKE` 延时、MySQL `SLEEP`），观察响应耗时。
4. 确认后替换为 UNION/布尔盲注 payload 取数据（本例进一步用 quine 满足 assert，见同批 quine 卡）。

## PoC

```http
POST /flag/ HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryYvbD7Ke5rzcVI8sN

------WebKitFormBoundaryYvbD7Ke5rzcVI8sN
Content-Disposition: form-data; name="username"

admin
------WebKitFormBoundaryYvbD7Ke5rzcVI8sN
Content-Disposition: form-data; name="password"; filename="password";
Content-Disposition: form-data; name="password";

' union select 1,2,3 from auth_permission where 1337=LIKE('ABCDEFG',UPPER(HEX(RANDOMBLOB(1000000000)))) -- asdf
------WebKitFormBoundaryYvbD7Ke5rzcVI8sN--
```

```text
# Time-based 验证：请求挂起约与 RANDOMBLOB 计算时间相当（原文 Burp 显示 Waiting），
# 普通参数路径同一 payload 被 WAF 403，说明值未被 WAF 检查而进入了后端 SQL。
```

## 变体与关联

- 其他 multipart 解析差异：boundary 后追加逗号/声明多个 boundary（WAF 与后端取不同边界）、`name` 转义引号导致 PHP rfc1867 重新归名（file part name override）、文件名换行截断等，见关联卡。
- 本卡差异点：利用**同一 part 重复 Content-Disposition** 让 Go 端把字段归类为文件、Django 端归类为表单值，实现"WAF 看不到、后端看得到"。
- 若后端是 PHP，重复头/引号转义的解析行为不同，需要按后端解析器调整构造。

## 检测与防御

- 防御：WAF 必须同时检查 `MultipartForm.File` 的文件名与文件内容，且对畸形头（重复 Content-Disposition、同时出现 filename 与同名表单字段）直接拒绝；不要在代理层做"全量解析再交给后端"的假设，尽量统一解析器或使用同一解析库；后端参数化查询。
- 检测：同一 part 出现多条 Content-Disposition、字段名在 File 与 Value 中重复出现；WAF 放行但后端 SQL 执行时间异常/返回数据异常。
