---
id: web-generic-file-upload-content-disposition-empty-segment-filename-waf-miss
title: Content-Disposition 在 name 后插入空段（;;）让 WAF 判定没有 filename 而放行：后端仍解析到 filename=t3.jsp 落盘
type: scenario
domain: web
path: web/generic/file-upload
technique: content-disposition-double-semicolon-filename-waf-miss
tags:
- web
- file-upload
- waf-bypass
- multipart
- parser-differential
- filename
cve: []
severity: medium
confidence: low
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1506
  verified_at: '2026-12-22T05:05:40+08:00'
  notes: 已对照原文 3.3.3 节核对：name="myfile";; filename="t3.jsp" 空段使 WAF 判无 filename、后端解析到 t3.jsp；卡内对解析器内部原因作了条件式推断并标 confidence low；未本地复现。
url: /docs/web/generic/file-upload/web-generic-file-upload-content-disposition-empty-segment-filename-waf-miss/
draft: false
kb_aliases:
- name="myfile";; filename
- 遗漏文件名 WAF
- 双分号 Content-Disposition
- filename 解析中断
---

## 一句话结论

WAF 的 multipart 解析器若在 `Content-Disposition` 里碰到空参数段（原文例子 `name="myfile";; filename="t3.jsp"`：name 后多了一个 `;`）就会提前结束解析、认为该 part 没有 filename，因此不做上传检查；而容器/后端继续解析，仍取到 `filename="t3.jsp"` 并按该后缀落盘，形成绕过。

## 原理

- `Content-Disposition: form-data; name="myfile";; filename="t3.jsp"` 在 `name="myfile"` 与 `filename=` 之间多出一个空段 `;;`。
- 原文描述：WAF 遇到 `name="myfile";;` 时认为没有解析到 filename（解析在空段处中断/判空即视为无 filename），不触发上传检测规则。
- 后端容器继续按 `;` 分段解析该 header，跳过空段，最终拿到 filename=`t3.jsp` 并按它保存文件。
- 两边解析器对“空段”的处理不同：WAF 没看到文件名，后端照常落恶意文件。

## 触发条件

- 上传点前置 WAF 做 filename/后缀检查，且其解析器在空参数段处会判定“没有 filename”。
- 后端容器容忍空段并继续解析出后续 filename。
- 落盘保留可执行后缀（如 .jsp/.php）。

## 利用步骤

1. 拦截 multipart 上传请求。
2. 将 `Content-Disposition` 改为 `form-data; name="myfile";; filename="t3.jsp"`（name 后插入 `;;` 空段）。
3. 发送请求；WAF 误判没有 filename 放行，后端解析到 t3.jsp 落盘。
4. 访问上传后的文件验证执行。

## PoC

```http
POST /upload HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----x

------x
Content-Disposition: form-data; name="myfile";; filename="t3.jsp"
Content-Type: application/octet-stream

<jsp webshell bytes>
------x--
```

## 变体与关联

- 关联：[[web-generic-file-upload-multipart-filename-quote-compat-waf-parser-differential]]（filename 引号兼容差异）、[[web-generic-file-upload-php-content-disposition-parser-differential-waf-bypass]]（分号分词/重复 filename）、[[web-generic-file-upload-multipart-duplicate-filename-waf-aspx-bypass]]。
- 变体：空段可放在 name 后或参数之间，`;;` 也可换成多余分号、空参数等“空 token”变形，视 WAF 解析器实现尝试。
- 边界：具体哪类 WAF 在空段处判无 filename 需实测；若 WAF 继续解析或直接拒绝畸形头则失效。

## 检测与防御

- 防御：WAF 解析 Content-Disposition 时遇空段不应判定无 filename，应继续解析或直接拒绝畸形头；后端对畸形 Content-Disposition 做严格校验。
- 检测：出现 `;;` 等空参数段的 Content-Disposition 上传请求；上传文件后缀与业务不符的告警。
