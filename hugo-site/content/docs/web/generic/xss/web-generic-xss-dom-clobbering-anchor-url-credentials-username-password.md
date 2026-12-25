---
id: web-generic-xss-dom-clobbering-anchor-url-credentials-username-password
title: DOM Clobbering 用锚 href 的 URL 凭据构造 x.username/x.password 可控值
type: scenario
domain: web
path: web/generic/xss
technique: dom-clobbering-anchor-url-credentials
tags:
- web
- xss
- dom-clobbering
- anchor
- url-credentials
- named-property
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1211
  verified_at: '2026-12-14T03:43:53+08:00'
  notes: 已对照原文全文核对：ftp:用户名:密码@host 的 href 使锚 username/password DOM 属性可控，HTTP URL 凭据段同样适用，与原文一致；dedup 判 likely_duplicate 于 window-name-collision，但该卡仅覆盖通用 href/src 读取，未覆盖锚 URL 凭据属性，PoC 与 sink 不同，保留独立卡成立。
url: /docs/web/generic/xss/web-generic-xss-dom-clobbering-anchor-url-credentials-username-password/
draft: false
kb_aliases:
- 锚 username password 属性
- href URL 凭据 clobber
- ftp 凭据段覆盖全局
- 认证配置对象劫持
- x.username 覆盖
---

## 一句话结论

当页面脚本读取某个未声明全局对象的 `.username`/`.password`（常见于认证配置、Basic Auth 参数、登录接口参数）时，注入 `<a id=x href="ftp:Clobbered-username:Clobbered-Password@a">`，让 `window.x` 指向该锚元素，而 HTMLAnchorElement 的 `username`/`password` DOM 属性会从 href 的 URL 凭据段取值，从而把这两个字段替换为攻击者控制的字符串。

## 原理

- 命名属性机制让带 `id=x` 的锚元素顶替未声明的全局 `x`。
- HTMLAnchorElement 把 `href` 解析为 URL 记录，并暴露 `username`/`password` 属性，对应 URL 中 `user:password@host` 的凭据段；FTP URL 与使用 `@` 提供凭据的 HTTP URL 都适用。
- 因此脚本读 `x.username`/`x.password` 时拿到的是 href 里攻击者写入的凭据字符串，而不是预期配置值。
- 该手法不执行脚本、不含事件属性，可穿过只查 `<script>`/`on*` 的过滤器；前提是目标确实读取这两个属性名，且值进入有影响的 sink（认证头、登录请求、模板拼接等）。

## 触发条件

- HTML 注入点允许 `a` 标签及 `id`/`href` 属性。
- 目标脚本使用未声明的全局对象并读取其 `.username`/`.password` 属性（`var`/`let` 声明会遮蔽注入元素）。
- 读取到的值进入认证、请求或输出 sink。

## 利用步骤

1. 审计脚本，找未声明全局的 `x.username`/`x.password` 读取点及去向。
2. 注入锚元素，`href` 用 `ftp:` 或带 `@` 的 http URL，把凭据段设为想要的字符串。
3. 触发业务逻辑，验证 `x.username`/`x.password` 返回注入值。

## PoC

```html
<a id=x href="ftp:Clobbered-username:Clobbered-Password@a">
<script>
alert(x.username)  // Clobbered-username
alert(x.password)  // Clobbered-Password
</script>
```

## 变体与关联

- 协议变体：`ftp:` 与 `http://user:pass@host/` 均可；特殊协议会对凭据中的部分字符做百分号编码，需要原样字符时改用非特殊协议或 base 技巧（见关联卡）。
- 属性变体：除 username/password 外，锚的 `hostname`、`pathname`、`protocol`、`search` 等字符串 DOM 属性同样可被 href 控制，取决于目标脚本读哪个属性。
- 关联：[[web-generic-xss-dom-clobbering-window-name-collision]]（命名属性基础）；[[web-generic-xss-dom-clobbering-anchor-url-encoding-bypass-non-special-scheme-base]]（编码绕过）；[[web-generic-xss-dom-clobbering-htmlcollection-anchor-cid-quote-injection]]（锚字符串化取值）。
- 边界：原文仅演示属性读取成功，未给出端到端业务利用；实际危害取决于读取 .username/.password 的 sink，故 confidence 定为 medium。

## 检测与防御

- 检测：全局变量在运行期变成 HTMLAnchorElement；认证配置对象字段来源异常。
- 防御：变量用 `const`/`let` 声明并模块化；读取前做 `typeof === 'string'` 校验；净化禁止 `a` 的 `id`/`name`/`href` 或整体禁止 `id`/`name` 属性；认证参数在服务端生成而非依赖前端全局配置。
