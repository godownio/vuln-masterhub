---
id: web-generic-csrf-shared-parent-domain-cookie-tossing-tornado-query-xsrf
title: 共享父域 cookie tossing + tornado 查询参数 CSRF token：伪造 _xsrf 后跨站 POST 安装扩展接管云 Notebook
type: scenario
domain: web
path: web/generic/csrf
technique: shared-parent-domain-cookie-tossing-tornado-query-csrf-token
tags:
- web
- csrf
- cookie-tossing
- shared-domain
- tornado
- jupyter
- cloud
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-12'
updated: '2026-12-13'
verification:
  verified_by: V1100
  verified_at: '2026-12-13T01:23:52+08:00'
  notes: 已对照原文4.4节核对，共享父域cookie tossing配合tornado查询参数_xsrf实现跨站POST安装扩展接管Notebook一致
url: /docs/web/generic/csrf/web-generic-csrf-shared-parent-domain-cookie-tossing-tornado-query-xsrf/
draft: false
kb_aliases:
- cookie tossing
- 共享父域 cookie 覆盖
- _xsrf cookie 注入
- tornado query CSRF token
- Jupyter 扩展接管
- 云 Notebook 一键接管
---

## 一句话结论

当云服务给每个租户分配同一父域下的子域（如 `*.notebooks.googleusercontent.com`）且允许租户在自己的子域上执行 JS 时，攻击者可在自己子域的页面里用 `document.cookie` 写入 `Domain=<父域>` 的同名 `_xsrf` cookie（cookie tossing），再利用 tornado 支持从查询参数读取 CSRF token 的特性把 token 一并放进 POST URL——这样就能对受害者的 Jupyter 发起带正确 CSRF token 的跨站 POST，调用扩展安装接口植入恶意扩展，最终接管其 Notebook 容器。

## 原理

- **共享父域下的 cookie 规则**：子域可以读写父域的 cookie，父域不能反向读子域；多个子域设置同名 cookie 时，Path 更严格者优先，cookie tossing 可通过更具体的 Path 覆盖原值。共享父域的流式方案（未注册进 Public Suffix List）默认允许一个租户的页面操作父域 cookie。
- **Jupyter/tornado 的 CSRF 校验**：tornado 的 XSRF 防护比较 cookie 中的 `_xsrf` 与请求携带的 token，token 的合法来源不止 `X-XSRFToken` 头，还可以是表单字段或**查询参数**。
- **跨站限制的突破**：普通跨站表单无法设置自定义头 `X-XSRFToken`（会被 CORS 拦截），但可以发写法自由的 POST（`enctype=text/plain` 不触发预检）；把 `_xsrf` 放进 action URL 的查询串即可绕过“不能改头”的限制，而 cookie 侧已由 cookie tossing 覆盖为同一值。
- **到 RCE 的一步**：Jupyter 扩展安装接口在服务端执行安装逻辑/加载扩展代码，攻击者借 CSRF 安装恶意扩展后即可在 Notebook 容器中执行任意代码，容器通常持有该租户的云凭据与会话。

## 触发条件

- 云服务使用共享父域为不同租户分配子域，且租户页面可在其子域上执行任意 JS（原文案例为 GCP AI Hub/Notebooks）；
- 父域未列入 Public Suffix List（否则浏览器会禁止 cookie 设置到该父域）；
- 受害者已登录 Notebook，攻击者能诱导其打开攻击页面；
- 目标 tornado 版本接受查询参数中的 `_xsrf`，受害 Notebook 提供扩展安装等可产生代码执行的 POST 接口。

## 利用步骤

1. 攻击者准备一个位于同一父域下的页面（自己租户的子域即可），页面加载后设置父域 cookie：`document.cookie='_xsrf=1;Domain='+base_domain+';Path=/'`。
2. 页面内构造表单，`action` 指向受害 Notebook 的扩展安装接口并在查询串带上 `_xsrf=1`，`method=POST`、`enctype=text/plain`，用于发送扩展安装所需的数据。
3. 用 JS 自动提交表单；受害者浏览器会把父域 `_xsrf=1` cookie 与 URL 中的 `_xsrf=1` 一起送到 Notebook，tornado 校验通过。
4. 恶意扩展被安装并执行，攻击者在受害者 Notebook 容器中获得命令执行/凭据访问能力。

## PoC

原文 PoC 结构（域名换成占位符，自写整理）：

```html
<!-- 托管在攻击者控制的同父域子域上 -->
<form action="https://<victim-id>-dot-<region>.notebooks.googleusercontent.com/lab/api/extensions?_xsrf=1"
      method="POST" enctype="text/plain">
  <!-- 扩展安装接口所需字段：原文 PoC 未展示完整请求体，此处按接口要求填写 -->
  <input type="hidden" name="any_post_data" value="..." />
</form>
<script>
  var base_domain = document.domain.substr(document.domain.indexOf('.'));
  document.cookie = '_xsrf=1;Domain=' + base_domain + ';Path=/';
  document.forms[0].submit();
</script>
```

原文案例中该步骤后即可调用扩展安装功能，最终接管 Notebook 容器。PoC 未在本机复跑。

## 变体与关联

- **其他共享父域服务**：任何把租户内容放在同一父域子域下的 SaaS（对象存储静态托管、API 管理控制台、Notebook/AI 平台）都可能出现同类 cookie tossing，可用于绕过 CSRF 防护、会话固定或读取父域 cookie。
- **其他校验组合**：框架若同时接受 cookie/头/表单/查询参数中的 token，且 cookie 可被父域写入，就具备同类绕过条件；不限于 tornado。
- **关联**：[[web-generic-csrf-samesite-strict-bypass-sibling-domain-cswsh]]（兄弟域场景）、[[web-generic-csrf-referer-weak-validation-subdomain-query-unsafe-url]]（子域相关校验缺陷）；本卡核心是 cookie tossing 与 query token 的组合。

## 检测与防御

- **域名隔离**：把多租户域注册进 Public Suffix List，或为每个租户使用独立的可注册域，禁止租户子域向父域写 cookie。
- **CSRF token 使用**：token 只从请求头读取并与会话绑定，拒绝从查询参数/表单取 token；校验 token 与当前会话严格对应。
- **Cookie 属性**：会话与 CSRF cookie 设置 `SameSite=Lax/Strict`、`Secure`、`HttpOnly`（`_xsrf` 需要 JS 可读的场景除外，应改为头部双提交）。
- **扩展与高风险接口**：安装扩展等操作要求二次确认/管理员权限，限制可安装来源；监控异常的扩展安装请求。
