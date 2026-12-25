---
id: web-generic-xss-cszcms-email-logs-user-agent-stored
title: CSZ CMS 1.2.7 私信触发 email_logs 记录未过滤 User-Agent，后台首页原样 echo 致管理员存储型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: cszcms-email-logs-user-agent-stored-xss
tags:
- php
- cszcms
- cms
- xss
- stored-xss
- user-agent
- email-logs
- codeigniter
cve: []
severity: high
confidence: high
affected_versions: CSZ CMS 1.2.7（1.2.8 删除后台 echo 代码）
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1184
  verified_at: '2026-12-13T19:54:19+08:00'
  notes: 已对照原文与图 03/04/05/09/10/11 核对：POST /member/insertpm 带 User-Agent <script>alert(1)</script>、email_logs.user_agent 入库、admin/home.php 第 164 行 echo $el[user_agent] 未编码、管理员登录后台弹窗、1.2.8 删除该输出，与卡内链一致；Input::user_agent 默认 xss_clean=NULL、db->set 仅 SQL 转义亦经源码确认；affected_versions 按原文 1.2.7（1.2.8 修复）；未实际复现
url: /docs/web/generic/xss/web-generic-xss-cszcms-email-logs-user-agent-stored/
draft: false
kb_aliases:
- CSZ CMS XSS
- email_logs user_agent XSS
- User-Agent 存储型 XSS
- 私信触发管理员 XSS
- Codeigniter user_agent 未过滤
---

## 一句话结论

CSZ CMS 1.2.7 中，任意注册用户给管理员发私信会走到 `sendEmail()`，其邮件日志落库时用 `$this->input->user_agent()` 取 User-Agent——该调用默认 `xss_clean=NULL` 不做 HTML 过滤；随后后台首页 `cszcms/views/admin/home.php` 把 `email_logs.user_agent` 原样 `echo` 渲染，管理员一登录后台首页即执行攻击者写在 UA 里的 `<script>`，形成匿名注册用户打管理员的存储型 XSS。

## 原理

- **入口**：前台私信 `/member/insertpm`（`cszcms/controllers/Member.php::insertpm`）对 `title`/`message` 调用了 `$this->input->post(..., TRUE)`（第二个参数 `xss_clean=TRUE` 会过滤），但发送逻辑进入 `Csz_auth_model::send_pm` 后，当收件人开启 `pm_sendmail` 时会调用 `Csz_model::sendEmail()` 通知邮件。
- **日志落库点**：`sendEmail()` 在末尾按配置写 `email_logs`：`$this->db->set('user_agent', $this->input->user_agent(), TRUE)`。`Input::user_agent($xss_clean = NULL)` 默认不启用 xss 过滤；`CI_DB_query_builder::set` 的第三个参数只控制 SQL 转义（`$this->escape($v)`），不做 HTML 编码。于是 UA 头原文进入数据库。
- **输出点**：后台首页模板 `cszcms/views/admin/home.php` 的「Recent Email Logs」区块直接 `<?php echo $el['user_agent'] ?>` 输出，没有 `htmlspecialchars`；管理员每次打开后台首页都会渲染这条日志。
- **为什么持久且高权限**：UA 是攻击者在私信请求里自行设置的任意字符串（无需出现在页面表单），数据已入库，触发发生在管理员会话的后台页面——典型的「请求头 → 数据库日志 → 管理后台渲染」存储型 XSS，可窃取管理员 Cookie/令牌或代发后台操作。
- **修复**：1.2.8 直接删除了 `home.php` 中该段日志输出代码（未修根因，属于删 sink）。

## 触发条件

- 目标为 CSZ CMS 1.2.7。
- 站点允许前台注册并开放私信功能；能向管理员账号（如 Admin User）发送私信。
- 系统开启 `email_logs` 且收件人 `pm_sendmail` 开启（默认配置下私信会尝试发通知邮件并落日志）。
- 管理员会访问后台首页（登录即首页）。

## 利用步骤

1. 注册普通账号并登录，进入 Inbox → Send，收件人选择管理员（如 `* Admin User`），标题与正文随意。
2. 抓取 `/member/insertpm` 的提交请求，把 `User-Agent` 改成 XSS 载荷，如 `<script>alert(1)</script>` 或带外带逻辑的脚本，放行。
3. 数据库 `email_logs` 新增一条 `user_agent` 为载荷的记录（可在自己的库里验证）。
4. 管理员登录后台或打开后台首页时，`home.php` 渲染该日志触发脚本；可据此读取 `document.cookie` 外带到收集端，用管理员会话接管后台。
5. 若 UA 中有尖括号过滤，可换成属性闭合型载荷（参考关联卡）。

## PoC

```http
POST /member/insertpm HTTP/1.1
Host: target
Cookie: <普通会员会话>
Content-Type: application/x-www-form-urlencoded
User-Agent: <script>alert(1)</script>

to[]=1&title=hello&message=hi&send=Send
```

后台首页对应渲染（未编码）：

```php
<span style="font-style: italic; font-size:12px;"><?php echo $el['user_agent'] ?></span>
```

## 变体与关联

- 变体：同表还记录 `ip_address`（`$this->input->ip_address()`），若可经 `X-Forwarded-For` 等头控制且同样原样输出，可作第二条注入通道。
- 变体：UA 尖括号被过滤时改用属性闭合载荷（`"` 提前结束属性再引入事件属性），见 [[web-generic-xss-request-header-html-attribute-breakout]]。
- 关联：[[web-generic-xss-h3blog-username-xff-log-stored-xss]]、[[web-generic-xss-xinhu-oa-xff-login-log-stored-xss]]（请求头写库、后台日志/列表渲染触发的同类存储 XSS）
- 边界：升级 1.2.8 移除该输出后失效；若后台对日志字段做了 HTML 编码或 CSP 禁止内联脚本，也无法执行。

## 检测与防御

- 检测：`email_logs.user_agent` 出现 `<script`、`onerror`、引号闭合等 HTML 特征；同一会员短时间内向管理员发送私信并携带异常 UA；管理员浏览后台首页时浏览器发起异常外联。
- 防御：输出侧统一 `htmlspecialchars`/模板转义（一切后台日志、列表、详情页）；入库侧对 UA/IP 等请求头做白名单化（长度限制、字符过滤）；后台 Cookie 加 HttpOnly/SameSite 并部署 CSP；私信发送加频率限制。
