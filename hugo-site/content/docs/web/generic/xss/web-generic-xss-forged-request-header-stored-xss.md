---
id: web-generic-xss-forged-request-header-stored-xss
title: 伪造请求头打存储型 XSS：服务端把 User-Agent / Referer 等请求头当可信数据原样入库，页面或后台日志渲染未编码时在管理员/查看者浏览器执行
type: scenario
domain: web
path: web/generic/xss
technique: forged-request-header-stored-xss
tags:
- xss
- stored-xss
- http-header
- user-agent
- referer
- forgery
- log
- web
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1534
  verified_at: '2026-12-22T14:51:38+08:00'
  notes: 已仅凭正文核对（原文 27 处图片引用均指向失效域名、无图可读，卡内未补写图片内容）：请求头由客户端可控、开发者把 Headers 当可信数据入库未转义、伪造头落库后他人一登录即执行、平台 ID 可预测导致影响所有用户、头值拼 SQL 的旁注、Java URLConnection.setRequestProperty 示例均与正文一致；平台名/人名/站点域名已匿名化，卡内无失效域名。已补注原文泛称请求头、具体头名（User-Agent/Referer/XFF）为常见示例。dedup 排除自身后无 likely_duplicate；与请求头属性闭合反射型卡（无尖括号 payload 技巧）及 h3blog/cszcms/xinhu 等单一产品案例卡路径不同，通用存储型类卡边界成立。未实跑。
url: /docs/web/generic/xss/web-generic-xss-forged-request-header-stored-xss/
draft: false
kb_aliases:
- 请求头伪造 存储型 XSS
- User-Agent 存储型 XSS
- 请求头入库 XSS
- 伪造请求头 XSS
- Referer 头存储型 XSS
- Header 记录日志 XSS
---

## 一句话结论

服务端常把 User-Agent、Referer、X-Forwarded-For 等请求头当作「可信元数据」原样记录进数据库（访问日志、审计、登录日志），之后在页面/后台未做 HTML 编码地渲染；攻击者用代理或浏览器插件把请求头改成 XSS 载荷，载荷随请求落库，管理员或浏览该记录的用户打开页面时执行——存储型 XSS。

## 原理

- **请求头由客户端完全可控**：HTTP 请求由客户端主动发出，服务器按协议解析，头值可任意改写（代理拦截、浏览器篡改插件、脚本直接构造均可）。
- **开发者盲区**：「从 Headers 里取出来的数据是安全可靠的」——于是放心记录进数据库，甚至放心拼 SQL（原文提到某论坛程序曾因此类拼接出现 SQL 注入；该变体另卡）。注：原文泛称「请求头」未点名具体头，User-Agent/Referer/X-Forwarded-For 为常见可伪造头示例（原文请求头输出示例中含 user-agent）。
- **落库 → 二次渲染**：日志/审计/后台页面把头的值原样输出（没有 HTML 实体编码），存进库里的 `<script>` 就在查看者浏览器里执行。原文案例：某 XSS 平台记录用户请求头时未转义，伪造的头直接入库，只要其他用户一登录就会自动执行。
- **影响面放大**：若记录按用户 ID 展示且 ID 可预测，一条恶意记录就能覆盖所有查看者（原文：该平台 ID 容易预测，所有用户被影响）。
- **与反射型头 XSS 的区别**：载荷先入库，之后每次查看都触发（持久化），不依赖受害者携带恶意头。

## 触发条件

- 应用把某个请求头（User-Agent、Referer、X-Forwarded-For 等）写入数据库，并在页面/后台未编码地渲染；
- 攻击者能发送自定义请求头（自建请求/代理/浏览器插件；Java 里可用 `URLConnection.setRequestProperty`）；
- 有受害者（管理员）会查看该记录。

## 利用步骤

1. 找记录请求头的功能：访问日志、登录/审计日志、统计、反馈等；
2. 用代理或浏览器篡改插件拦截请求，把 User-Agent / Referer 等头改成 XSS 载荷；
3. 发送请求让载荷落库；
4. 等管理员/用户查看对应页面时执行（可先在自己的回显页确认）。

## PoC

```http
GET / HTTP/1.1
Host: target
User-Agent: <script>alert(document.cookie)</script>
Referer: "><img src=x onerror=alert(1)>
```

Java 侧伪造请求头（原文示例，自定义头同理）：

```java
URL realUrl = new URL(url);
URLConnection connection = realUrl.openConnection();
connection.setConnectTimeout(5000);
connection.setReadTimeout(5000);
connection.setRequestProperty("accept", "*/*");
connection.setRequestProperty("connection", "Keep-Alive");
// connection.setRequestProperty("User-Agent", payload);
```

## 变体与关联

- 同类通用卡（请求头 → SQL 注入）：[[web-generic-sqli-http-header-injection]]
- 具体案例：[[web-generic-xss-h3blog-username-xff-log-stored-xss]]、[[web-generic-xss-cszcms-email-logs-user-agent-stored]]、[[web-generic-xss-xinhu-oa-xff-login-log-stored-xss]]、[[web-generic-xss-log-pipeline-field-deduction-blind-xss]]
- 属性闭合/反射变体：[[web-generic-xss-request-header-html-attribute-breakout]]
- 头值先入库再被拼进 SQL 的二次注入：见 [[web-generic-sqli-http-header-injection]] 的二次注入段

## 检测与防御

- 检测：请求头里出现 `<script`、`onerror`、`"><` 等 HTML 片段；日志/数据库中出现含 HTML 的 UA/Referer。
- 防御：按输出上下文做 HTML 编码（入库不编码、渲染时编码）；头值白名单/长度校验；日志后台渲染转义；CSP；敏感 Cookie 加 HttpOnly。
