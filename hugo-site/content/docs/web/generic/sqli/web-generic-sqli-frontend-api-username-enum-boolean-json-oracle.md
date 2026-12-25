---
id: web-generic-sqli-frontend-api-username-enum-boolean-json-oracle
title: 移动端前台接口布尔盲注：登录响应差异枚举有效用户名，username 参数闭合单引号后 AND 1=1/1=2 以 JSON 字段有无为 oracle
type: scenario
domain: web
path: web/generic/sqli
technique: frontend-api-username-enum-boolean-blind-json-oracle
tags:
- web
- sqli
- boolean-blind
- frontend
- api
- mobile
- username-enumeration
- json
- oa
- pentest
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1242
  verified_at: '2026-12-14T10:53:05+08:00'
  notes: 已对照原文与23张截图核对（放大截图20/21确认参数与闭合）：实际 payload 为 username=wangj' AND 1=1 AND 'sql'='sql，真条件返回 {"id":...}、1=2 返回 {}；原稿的 name/sql1 已按截图修正为 username/'sql'='sql；用户名枚举、/display 未授权接口、响应内嵌 getUID、散列复用登录后台等环节与原文一致；PoC 打码占位未复跑
url: /docs/web/generic/sqli/web-generic-sqli-frontend-api-username-enum-boolean-json-oracle/
draft: false
kb_aliases:
- OA 前台注入
- 前台接口布尔盲注
- username 参数 AND 1=1
- '''sql''=''sql 闭合'
- JSON 布尔 oracle
- 移动端 API 注入
---

## 一句话结论

移动端/前台查询接口只校验前端页面、不校验会话，且登录接口对“用户不存在”和“密码错误”返回不同响应码时，可先枚举出有效用户名，再在查询参数上闭合单引号（如 `username=wangj' AND 1=1 AND 'sql'='sql`）构造恒真/恒假条件，以 JSON 响应中字段的有无（`{"id":"..."}` 对比 `{}`）作为布尔 oracle 确认并逐位取数；最终拿到用户表散列，管理员与测试账号散列相同、口令复用，登录后台。

## 原理

- **用户名枚举前置**：移动端登录接口（username/password/uuid）返回数字/字符串状态码，前端 JS 用 `data==...` 映射文案，区分“用户名不存在，请检查用户名是否正确”“用户名或密码错误”“此设备已冻结”等；对同一口令遍历用户名时，响应码/长度差异即可判定账号是否存在。
- **接口发现**：Web 前端 JS、目录扫描、端口扫描都没有结果时，转向 APP：从支持群/下载站取得 APK/JAR，反编译找到接口地址并用模拟器抓包；接口响应体中还会内嵌 `mui.ajax(".../getUID")` 一类 JS，可继续从中提取下一个接口。
- **注入点**：查询类接口把参数直接拼进 SQL 字符串（形如 `... username='$username' ...`），且接口未做会话鉴权。发送 `username=wangj' AND 1=1 AND 'sql'='sql` 时语句变为 `username='wangj' AND 1=1 AND 'sql'='sql'`，恒真命中记录，返回 `{"id":"..."}`；把 `1=1` 换成 `1=2` 后返回 `{}`，形成稳定的布尔 oracle。
- **为什么先要有效用户名**：查询以用户名为过滤条件，不存在的用户名不会命中任何行，即使恒真条件也返回空；因此必须先通过登录响应差异枚举出真实存在的用户名（本例 `wangj`），注入才有可观察差异。
- **取数**：把 `1=1` 替换为针对目标表/列的逐字符判断（如子查询 + `substr`），按 JSON 字段有无判断真假，逐位提取用户表；本例取到用户名与散列列表，观察到管理员与测试账号散列相同，结合已获得的测试账号口令直接登录管理员。
- **成立边界**：接口无鉴权或只在前端做跳转控制；参数进入 SQL 字符串拼接；响应存在可稳定区分的字段/长度差异；至少掌握一个有效用户名。

## 触发条件

- 移动端/前台存在未做会话校验的查询接口，参数直接拼接进 SQL。
- 登录接口对不存在用户与密码错误返回不同状态码/文案，可枚举用户名。
- 响应为 JSON 等结构化格式，真假条件对应字段有无或长度差异（本例 `{"id":...}` 与 `{}`）。
- 已获得至少一个有效用户名，且目标查询以其为过滤条件。

## 利用步骤

1. 从 APP 反编译结果与抓包流量中整理 API 基址与接口表；从接口响应内嵌 JS 中继续提取新接口（如 getUID 一类）。
2. 对登录接口用小字典遍历用户名，按响应码/文案差异筛出有效账号（如 `wangj`）。
3. 对查询接口先发正常请求记录基线响应，再在参数后加单引号观察报错/差异；用 `AND 1=1` 与 `AND 1=2` 对比确认布尔注入（注意用 `'sql'='sql` 之类的恒真比较补回被闭合的尾引号）。
4. 用逐字符子查询替换恒真条件，按 JSON 字段有无逐位提取库名、表名、用户表字段。
5. 取到账号散列后尝试口令复用/弱口令比对；本例管理员与测试账号散列相同，直接用已知测试账号口令登录后台。

## PoC

```http
POST /api/xxx/query HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

username=wangj' AND 1=1 AND 'sql'='sql
```

```http
POST /api/xxx/query HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

username=wangj' AND 1=2 AND 'sql'='sql
```

真条件返回 `{"id":"..."}`，假条件返回 `{}`。说明：原文对主机、路径与部分参数做了打码，上述请求按截图中的参数形态整理；`'sql'='sql` 用于补回原语句被闭合的尾引号，实际列名/闭合方式需按目标调整；未复跑。

## 变体与关联

- 变体：接口带报错回显时可改用报错/UNION 取数；JSON 差异不稳定时改用时间盲注。
- 关联：前端 JS 直接暴露未授权查询接口的同类入口见 [[web-generic-sqli-frontend-js-hidden-identity-get-oracle-union]]；登录文案差异枚举用户名的通用手法见 [[web-generic-auth-error-message-username-enumeration]]；APP 静态反编译与流量发现接口见 [[pentest-recon-apk-static-backend-url-shadow-asset]]、[[pentest-recon-mobile-app-traffic-shadow-asset]]；布尔盲注标准提取流程见 [[web-generic-sqli-boolean-blind-length-substr-intruder]]。
- 边界：接口有鉴权、参数化查询、响应差异被统一时该链不成立。

## 检测与防御

- 接口侧：所有查询使用参数化/预编译；查询接口统一会话与权限校验，不能只靠前端跳转。
- 登录侧：统一“用户名或密码错误”文案与状态码，避免用户名枚举；对同一来源的用户名遍历做频率限制。
- 运行期：监控 JSON 接口参数中的单引号、`AND 1=1`/`1=2`、子查询与 `substr` 组合；对无 Cookie 的查询请求做鉴权告警。
- 口令治理：禁止管理员与测试账号共用口令，强制修改默认/弱口令。
