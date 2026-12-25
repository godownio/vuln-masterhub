---
id: web-generic-csrf-nginx-valid-referers-none-missing-referer-bypass
title: 'Nginx valid_referers 把 none 列为合法来源：请求不带 Referer 时 $invalid_referer 为空直接放行，meta referrer=no-referrer / HTTPS→HTTP 降级 / data: 请求都能让 Referer 校验形同虚设'
type: scenario
domain: web
path: web/generic/csrf
technique: nginx-valid-referers-none-missing-referer-bypass
tags:
- web
- nginx
- csrf
- referer
- misconfiguration
- referrer-policy
- header-absent
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1434
  verified_at: '2026-12-20T18:08:07+08:00'
  notes: '已对照原文核对：valid_referers none 语义（缺少 Referer 字段视为合法）、HTTPS→HTTP 降级/Referrer 策略/data: scheme 三类无 Referer 来源、常见配置问题列表均与原文一致；PoC 为按模块语义构造的示意（原文无配置样例与抓包），已在卡内注明；未实测'
url: /docs/web/generic/csrf/web-generic-csrf-nginx-valid-referers-none-missing-referer-bypass/
draft: false
kb_aliases:
- valid_referers none
- nginx Referer 校验绕过
- $invalid_referer none
- 无 Referer 绕过
- referer module none
- valid_referers none 不安全
---

## 一句话结论

Nginx 的 `ngx_http_referer_module` 用 `valid_referers` 定义合法来源、用 `$invalid_referer` 拦截 Referer 非法的请求；一旦把 `none` 写进合法列表（`valid_referers none ...`），"请求头中没有 Referer 字段"的请求就会被视为合法，`$invalid_referer` 为空、`if ($invalid_referer)` 不触发。而任何资源都能让浏览器发出不带 Referer 的请求——HTTPS 到 HTTP 的重定向、通过 `Referrer-Policy`（如 `<meta name="referrer" content="no-referrer">`）、`data:` scheme 等不可见请求——因此使用 `none` 等于取消 Referer 验证，基于它的 Referer 来源校验（CSRF、点击劫持防护等场景）可被绕过。

## 原理

- **模块语义**：`valid_referers` 列出合法 Referer；请求的 Referer 不合法时 `$invalid_referer` 置 1，典型用法：
  ```nginx
  valid_referers none blocked server_names *.victim.example;
  if ($invalid_referer) { return 403; }
  ```
- **`none` 的含义**（原文引用文档）：`none` —— 请求头中缺少 "Referer" 字段。也就是把"没有 Referer"列为合法来源。
- **配置该模块的典型问题**（原文）：`server_names` 写错服务器名；正则过于宽泛或写错；使用 `none`。
- **为什么 `none` 不好**：任何资源都可以让用户的浏览器在**没有 Referer 请求头**的情况下发起请求，例如：
  - 从 HTTPS 重定向到 HTTP 时（降级跳转通常不带 Referer）；
  - 通过设置 `Referrer-Policy`（页面 `<meta name="referrer" content="no-referrer">` 或响应头 `Referrer-Policy: no-referrer`）；
  - 不可见的请求，例如 `data:` scheme 发起的请求。
- **逻辑后果**：既然攻击者/受害者浏览器总能制造"无 Referer"请求，而 `none` 又让无 Referer 请求直接通过，Referer 校验就被完全抵消；文章指出模块常用于设置 X-Frame-Options（点击劫持保护）等场景，在这些依赖 Referer 判断来源的防护里同样失效。

## 触发条件

- Nginx 配置中 `valid_referers` 包含 `none`（许多模板默认带 `none`），并用 `$invalid_referer` 做拦截或交给后端做 Referer 判断。
- 被保护的动作/资源确实依赖 Referer 校验作为安全边界（CSRF 防护、来源限制、点击劫持防护等），且缺 Referer 时被放行。
- 攻击者能让请求不带 Referer：浏览器侧用 `<meta name="referrer" content="no-referrer">`、`Referrer-Policy` 响应头、HTTPS→HTTP 降级、`data:` 页面；非浏览器客户端则天然可省去 Referer。
- 若是 CSRF 场景：受害者已登录目标站，Cookie 随请求携带（SameSite=Lax/None 等相应条件成立）。

## 利用步骤

1. 探测目标是否存在 Referer 校验及其配置：带正常 Referer、伪造 Referer、完全不带 Referer 三种请求分别比较结果；"不带 Referer 也放行"即符合 `none` 生效的特征。
2. 确定被保护动作（如修改邮箱、转账、设置页操作），准备跨站利用页面。
3. 在攻击页设置 `<meta name="referrer" content="no-referrer">`（或在攻击响应中下发 `Referrer-Policy: no-referrer`），让页面发起的表单提交/跳转不带 Referer。
4. 诱使受害者访问攻击页自动提交请求；nginx 因 `none` 判定合法，请求到达应用并携带会话完成操作。
5. 备选无 Referer 途径：从 HTTPS 页面重定向到 HTTP 目标、在 `data:` 页面中构造请求；对无需浏览器参与的场景可直接用脚本省略 Referer 头。

## PoC

存在问题的 nginx 配置（`none` 使缺少 Referer 的请求通过）：

```nginx
valid_referers none blocked server_names *.victim.example;
if ($invalid_referer) {
    return 403;
}
```

攻击页（让自动提交的跨站请求不带 Referer）：

```html
<html>
  <head><meta name="referrer" content="no-referrer"></head>
  <body>
    <form action="https://victim.example/account/change-email" method="POST">
      <input type="hidden" name="email" value="attacker@evil.example">
    </form>
    <script>document.forms[0].submit();</script>
  </body>
</html>
```

请求到达 nginx 时没有 `Referer` 头 → 命中 `valid_referers none` → `$invalid_referer` 为空 → 不被 403 拦截。原文未附抓包实测，以上为按模块语义构造的验证示例。

## 变体与关联

- 关联：[[web-generic-csrf-referer-header-presence-meta-referrer]]——应用层「Referer 缺失即放行」的同一类缺陷（meta no-referrer 丢弃 Referer）；本卡是 nginx `valid_referers none` 的配置层形态，并补充 HTTPS→HTTP 降级、`data:` 等无 Referer 来源。
- 关联：[[web-generic-csrf-referer-weak-validation-subdomain-query-unsafe-url]]——Referer 校验过宽（子域/查询串/unsafe-url 场景）的另一类绕过。
- 变体：`server_names` 写错导致正常来源被拒、却仍把 `none` 当兜底；正则过宽把第三方来源列入合法。
- 边界：服务端改用 CSRF Token/Origin 校验、或把"Referer 缺失"视为非法（不写 `none`）时，该绕过不成立。

## 检测与防御

- 不要使用 `none`：`valid_referers` 只列可信来源（`server_names` 与受控域名），缺失 Referer 一律视为非法。
- 用 `$invalid_referer` 之外的强校验替代：CSRF Token、SameSite Cookie、Origin 校验；`ngx_http_referer_module` 更适合防盗链而非唯一安全边界。
- 检测：nginx 配置审计中查 `valid_referers` 里是否含 `none`；访问日志中对受保护路径出现空 Referer 的跨站提交。
- 加固：Referer 只能作为辅助信号，不能单独承担认证/授权/CSRF 防护。
