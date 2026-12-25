---
id: web-generic-auth-ldap-rdn-filter-injection-attr-fuzz-wildcard-description-flag
title: LDAP 查询页参数注入：报错 Missing RDN inside ObjectClass(document) 定性，*)(attr=* 属性名 fuzz 找 description，再用 *)(description=*flag前缀* 通配匹配回显 flag
type: scenario
domain: web
path: web/generic/auth
technique: ldap-rdn-filter-injection-attr-fuzz-wildcard-prefix-match
tags:
- ldap
- injection
- filter
- wildcard
- attribute-fuzz
- web
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1431
  verified_at: '2026-12-20T16:11:35+08:00'
  notes: 已对照原文核对：word.php?page= 注入、不传参报错 Missing RDN inside ObjectClass(document)、按 document 对象 RDN 清单逐个 *)(attr=* fuzz 得 description/documentPublisher 正常响应、*)(description=*<前缀>* 命中后条目整条渲染回显（caption）均与原文一致；原文具体 flag 前缀已脱敏为 flag/占位符；未实测。
url: /docs/web/generic/auth/web-generic-auth-ldap-rdn-filter-injection-attr-fuzz-wildcard-description-flag/
draft: false
kb_aliases:
- LDAP RDN 注入
- word.php page LDAP 注入
- Missing RDN inside ObjectClass
- LDAP 属性名 fuzz *)(attr=*
- LDAP 通配符匹配 flag 前缀
- LDAP 注入 对象类 document
---

## 一句话结论

当页面把 URL 参数直接拼进 LDAP 查询（本例 `word.php?page=<RDN>`），缺参数时后端报 `Missing RDN inside ObjectClass(document)`——既定性「后端是 LDAP、对象类是 document」，又给出可用属性名线索；用 `*)(attr=*` 逐个 RDN 属性做存在性 fuzz（响应从 `Query returned empty` 变成正常页面即存在），再把已知 flag 前缀放进通配条件 `*)(description=*<前缀>*`，命中的条目被正常页面渲染出来，flag 就在响应 HTML 里。

## 原理

- **未转义拼接**：输入直接进入 LDAP 过滤器/RDN 比较（`(attr=value)`），`*)(` 可以闭合当前条件并追加新条件；`*` 是 LDAP 通配符。
- **报错定性**：不传 `page` 返回 `Missing RDN inside ObjectClass(document)` → 后端在按 RDN（Relative Distinguished Name）查询 `document` 对象类；缺参报错本身泄露了对象类名。
- **属性 fuzz（存在性 oracle）**：`*)(<attr>=*` 表示「条目上该属性存在」；存在 → 查询命中、返回正常页面（Normal response）；不存在 → `Query returned empty`。原文据此筛出 `description` 和 `documentPublisher` 两个可用属性（其余 cn/seeAlso/l/o/ou/documentTitle/documentVersion/documentAuthor… 都为 empty）。
- **通配值匹配**：`*)(description=*<flag前缀>*` 用已知 flag 格式做子串匹配（LDAP 的 `*` 通配 + 大小写不敏感），匹配到的条目整条被渲染到页面里，flag 出现在 HTML（本例在 caption 元素）中。
- **为什么不用逐字符盲注**：已知 flag 前缀 + 通配符 + 页面回显整条记录，一次请求即可拿到；没有前缀时再退回通配符逐字符布尔盲注。
- **资料线索**：原文靠 OWASP LDAP Injection 与 LDAP ObjectClasses 文档查 document 对象的 RDN 清单（commonName、description、seeAlso、l、o、ou、documentTitle、documentVersion、documentAuthor、documentLocation、documentPublisher 等）来构造 fuzz 字典。

## 触发条件

- Web 应用用 LDAP 后端并把用户输入未转义拼进 filter/RDN；
- 响应可区分「命中（正常页面）」与「未命中（Query returned empty）」；错误回显泄露后端类型；
- 查询账号可匿名/低权限读取目标条目；flag 或敏感值存放在某属性里；
- 知道 flag 格式前缀（或可用通配符盲注）。

## 利用步骤

1. 不传参数访问 → 看报错（如 `Missing RDN inside ObjectClass(document)`），确认 LDAP 后端与对象类。
2. 参考 document 对象 RDN/属性清单，逐个试 `*)(<attr>=*`：正常页面 = 属性存在（本例 description、documentPublisher）。
3. 用已知 flag 前缀做通配匹配：`*)(description=*<prefix>*`、`*)(documentPublisher=*<prefix>*`。
4. 从命中响应的 HTML 中读取 flag（例：`caption` 元素里）。
5. 无前缀时对属性值做通配逐字符盲注，或先 `*)(objectClass=*` 确认真实过滤器结构。

## PoC

```http
GET /word.php?page=xxxxxx               -> Query returned empty
GET /word.php                          -> Missing RDN inside ObjectClass(document)
GET /word.php?page=*)(description=*     -> Normal response（属性存在）
GET /word.php?page=*)(cn=*              -> Query returned empty
GET /word.php?page=*)(description=*flag*  -> 200，响应 HTML 中出现 flag
```

说明：仅用于授权测试/竞赛环境；<prefix> 按题目格式替换。

## 变体与关联

- 关联 [[web-generic-auth-ldap-blind-wildcard-attribute-username-enumeration]]：同为 `)(attr=*` 属性 fuzz + 通配符，那条是登录框 SSO 场景的布尔盲注与用户名枚举；本卡是查询页 + 已知前缀通配匹配直接回显。
- 关联 [[web-generic-auth-ldap-filter-wildcard-attr-enum-spray]]：通配符登录绕过 + attr 参数任意属性枚举。
- 关联 [[web-generic-auth-ldap-octetstring-orderingmatch-userpassword-extract]]：对 userPassword 做字节比较盲注。
- 变体：`*)(objectClass=*` 确认真实过滤器；把属性字典按 LDAP ObjectClasses 文档扩展；用 `(|(a=*)(b=*))` 组合条件。
- 边界：输入按 RFC 4515 转义、绑定账号无读权限、或响应无差异时为盲打，需换 oracle。

## 检测与防御

- 防御：对 LDAP filter 特殊字符（`* ( ) \ \0`）按 RFC 4515 转义；用参数化/白名单构造过滤器；查询账号最小权限；不回显 LDAP 报错与查询细节；限制通配符查询与频率。
- 检测：参数中出现 `*)(`、`)(`、`|=`、`|(`、`&(`；同一接口大量空结果探测。
- 分析侧：先看报错与空响应差异找 oracle，再枚举属性，最后用已知前缀通配一步命中。
