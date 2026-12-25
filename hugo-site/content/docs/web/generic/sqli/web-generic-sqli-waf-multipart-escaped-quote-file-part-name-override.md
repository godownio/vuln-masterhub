---
id: web-generic-sqli-waf-multipart-escaped-quote-file-part-name-override
title: multipart Content-Disposition 转义引号 + 后置 name 覆盖：WAF 按 filename 误判为文件上传跳过正文检测，PHP 实际注册为普通 POST 参数
type: scenario
domain: web
path: web/generic/sqli
technique: waf-multipart-escaped-quote-file-part-name-override
tags:
- sqli
- waf-bypass
- multipart
- parser-differential
- content-disposition
- php
- rfc1867
- parameter-name
- file-part-confusion
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V920
  verified_at: '2026-11-17T19:38:36+08:00'
  notes: 已对照 8931 原文与 6 张图片核对：Content-Disposition form-data; name="name\"; filename=";name='username'" 报文与原文逐字符一致(img01)，php_ap_getword 的 \" 引号内 pos+=2 跳过、name 后值覆盖、filename 未成为键、正文 admin 注册为 $_POST['username'] 的解析链与原文源码一致；Nginx→php-fpm FastCGI 透传 multipart body(img03/04)、php-fpm listen 192.168.1.70:9000(img02)、响应 array(8) 且 first_name/last_name=admin(img01) 均核对一致。medium 适当：WAF 侧『见 filename 当文件上传跳过正文检测』原文仅在标题点明 WAF 绕过，未展开检测逻辑，属合理推断。dedup 最高 cosine 0.935 的 filename 解析差异卡落点是上传 webshell/落盘，本卡是普通 POST 参数名伪装，非同一利用链；与 multipart Content-Type/boundary 卡亦不同。
url: /docs/web/generic/sqli/web-generic-sqli-waf-multipart-escaped-quote-file-part-name-override/
draft: false
kb_aliases:
- 转义引号 name 覆盖
- filename 误判文件上传
- Content-Disposition 反斜杠
- $_POST 参数名覆盖
- PHP getword 引号转义
- multipart 参数伪装成文件
---

## 一句话结论

在 multipart part 的 `Content-Disposition` 中构造 `form-data; name="x\"; filename=";name='username'` 并让正文直接放参数值：WAF 在原始头里看到 `filename=` 会把该 part 当作文件上传、从而不按表单参数检查正文；而 PHP 的 rfc1867 解析器把 `\"` 视为转义引号、引号不在此闭合，`filename="` 被吞进前一个 `name` 的值里，随后 `;name='username'` 作为新的 `name` 覆盖参数名——最终 PHP 把正文注册为普通 POST 变量 `username`，值原样进入业务 SQL。

## 原理

- **WAF 视角（文件 part）**：多数 WAF/网关按 `Content-Disposition` 中是否出现 `filename` 区分「文件上传」与「普通表单字段」。原始报文头里明明有 `filename="`，WAF 会把该 part 归类为文件上传，只做文件内容/后缀类检查，不把它当作 POST 参数值跑 SQL 注入规则；正文里的值因此绕过了参数级检测。
- **PHP 视角（普通变量 + 后值覆盖）**：`rfc1867_post_handler` 循环调用 `getword(..., ';')` 按分号切段，再按 `=` 拆键值。底层 `php_ap_getword` 在引号内扫描时，遇到 `\` 且下一字符正是当前引号就 `pos += 2` 成对跳过——即 `\"` 被当作转义引号而不是闭合引号。于是 `name="name\"; filename="` 中：
  - `\"` 不闭合引号，扫描继续把 `; filename=` 也吞进引号内容，直到下一个 `"` 才闭合；
  - 第一段解析出的键是 `name`，值是 `name"; filename="`（反斜杠被丢弃）；
  - 下一段 `;name='username'` 再次给出键 `name`，而代码对 `param` 的处理是释放旧值再赋新值（后值覆盖前值），`param` 最终为 `username`；
  - `filename` 因为被吞进了上一个值，从未作为键被解析，PHP 不认为这是文件 part，正文 `admin` 作为普通表单值写入 `$_POST['username']`。
- **解析位置**：Nginx 只把 `CONTENT_TYPE`/`CONTENT_LENGTH` 与原始 body 通过 FastCGI 透传给 php-fpm（抓包可见 multipart 头与边界原样出现），参数拆分完全由 PHP 的 rfc1867 处理器完成，因此差异发生在 WAF 解析器与 PHP 解析器之间，与 Nginx 无关。
- **效果验证**：请求返回 200，页面输出 `array(8)`（user_id、first_name、last_name、user、password、avatar、last_login、failed_login），其中 first_name/last_name 均为 `admin`，说明业务确实把 `username=admin` 用于 SQL 查询并按正常逻辑返回记录。

## 触发条件

- 后端为 PHP（rfc1867 multipart 解析），业务从 `$_POST[参数名]` 取值并进入 SQL 等敏感 sink。
- 前置 WAF 对含 `filename` 的 part 按文件上传处理、跳过正文的表单参数检测（或其 SQLi 规则只覆盖普通表单字段）。
- 攻击者能发送原始 multipart 报文（Burp 等），可完全控制 `Content-Disposition`；值本身仍需通过 WAF 对该 part 的其他检查（本例值不含敏感关键字）。
- WAF 的解析器必须「看到 filename 就当文件」；若目标 WAF 与 PHP 同样把 filename 吞掉或直接拒绝畸形头，此构造无效，需换其他解析差异。

## 利用步骤

1. 确认业务参数名（如 `username`）与 WAF 拦截点：正常表单或普通 multipart 提交注入 payload 会被拦截。
2. 构造畸形 multipart：`Content-Type: multipart/form-data; boundary=--------1721837650`；part 头写 `Content-Disposition: form-data; name="name\"; filename=";name='username'"`，`Content-Type: image/jpeg`，正文放参数值。
3. 发送后观察：WAF 按文件 part 放行，PHP 把正文注册为 `$_POST['username']`；业务 SQL 使用该值。
4. 把正文替换为 SQL 注入 payload（按注入点语法闭合），完成 WAF 绕过；若单个值仍被拦，再叠加注释、大小写、编码等常规变换。
5. 本地验证：Nginx+php-fpm 环境用 `tcpdump` 抓 WEB→PHP 的 FastCGI 包确认 body 原样透传，或临时在页面 `var_dump($_POST)` 确认参数名与值；对照源码 `rfc1867_post_handler`/`php_ap_getword` 可复现解析结果。

## PoC

原始请求（最小构造）：

```http
POST /sql/post.php HTTP/1.1
Host: 192.168.1.72
Content-Type: multipart/form-data; boundary=--------1721837650
Content-Length: 156

----------1721837650
Content-Disposition: form-data; name="name\"; filename=";name='username'"
Content-Type: image/jpeg

admin
----------1721837650--
```

解析结果：`$_POST['username'] = 'admin'`（`filename` 未成为键，不是文件上传）；响应 `200` 并返回该用户的 8 个字段记录。把正文换成 SQL 注入 payload 即可承载实际攻击。

## 变体与关联

- **参数名变体**：把 `name='username'` 换成任意业务参数名（如 `id`、`keyword`），即可把值「改名」后投递；WAF 若按最后一个 `name` 取值则此招失效，需要换构造。
- **与 filename 后缀绕过同源不同用**：[[web-generic-file-upload-php-content-disposition-parser-differential-waf-bypass]] 利用同一个 `php_ap_getword` 反斜杠语义做 filename 后缀/落盘名差异（上传 webshell）；本卡的落点是让 WAF 把「普通参数」误判为「文件 part」、PHP 反向得到普通参数，不涉及落盘文件。
- **与 multipart 结构级绕过对比**：[[web-generic-sqli-waf-multipart-parser-differential-bypass]] 用 Content-Type 切换与 boundary 混淆；本卡是 Content-Disposition 内 `name`/`filename` 的语义差异，二者可组合尝试。
- **同源关联**：[[web-php-variable-name-normalization-waf-bypass]]（PHP 变量名归一化与 WAF 语义分叉）。

## 检测与防御

- **WAF**：按 RFC 7578 严格解析 `Content-Disposition`：正确处理 quoted-string 与 `\` 转义、不允许多个 `name`/`filename`、对不配对引号直接拒绝；对文件 part 与表单 part 一视同仁地对正文做敏感规则检测，不能因为出现 `filename` 就跳过参数检测。
- **后端**：参数名白名单；拒绝畸形 Content-Disposition；SQL 全部参数化，避免把用户可控参数名/值拼接进查询。
- **检测**：`Content-Disposition` 中出现 `\"`、重复 `name=`、引号内嵌套 `filename=` 等畸形头；同一请求里 WAF 判定为上传但后端收到的是普通 POST 参数；业务日志出现非预期参数名。
