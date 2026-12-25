---
id: web-generic-auth-strpos-negation-xml-login-injection
title: XML 登录用 !strpos($s,'<')||!strpos($s,'>') 判断：< 在首位时 strpos 返回 0 被取反为真，user/pass 未转义拼进 XML 造成结构注入
type: scenario
domain: web
path: web/generic/auth
technique: strpos-negation-xml-tag-injection-login-bypass
tags:
- php
- auth
- xml-injection
- strpos
- logic-bug
- simplexml
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1185
  verified_at: '2026-12-13T19:55:08+08:00'
  notes: 已对照原文核对 strpos 取反条件与 XML 拼接 payload；未实测登录注入
url: /docs/web/generic/auth/web-generic-auth-strpos-negation-xml-login-injection/
draft: false
kb_aliases:
- strpos 取反逻辑缺陷
- XML 注入登录绕过
- SimpleXMLElement 标签注入
- strpos 返回 0 被当 false
- 登录 XML 拼接
---

## 一句话结论

登录逻辑用 `(!strpos($user,'<') || !strpos($user,'>')) && (!strpos($pass,'<') || !strpos($pass,'>'))` 判断是否含有尖括号，本意是「两个字符都不存在才放行」，但 `strpos` 找到字符在首位时返回 0，`!0` 为 true；只要把 `<` 放在用户名第一位（甚至没有 `>`），整组条件即为真，随后 `sprintf('<user v="%s"/><pass v="%s"/>', $user, $pass)` 未转义，攻击者可注入 XML 标签/属性改变登录语义。

## 原理

- `strpos($haystack, $needle)` 返回首次出现位置（0 起）或 false；在布尔上下文里两者都可能「假」，但 `!strpos` 会把 0 和 false 都变成 true。
- 原条件等价于 `(不含'<' 或 不含'>')`：只要缺一个字符就通过；攻击者输入以 `<` 开头时 `strpos=0 → !0=true`，条件直接满足，`>` 是否存在无关紧要。
- `sprintf` 把用户串原样嵌入 XML 模板，user/pass 中的引号、尖括号可闭合 `<user v="..."/>` 并插入新标签/属性；`new SimpleXMLElement($xml)` 按攻击者构造的结构解析，登录校验读取的属性值可被改变（如注入 `pass` 或伪造管理员属性）。
- 根因是「校验语义与拼接语义不一致」：检查字符是否存在却没检查位置，也没做 XML 转义。

## 触发条件

- 登录接口把用户名/密码拼进 XML 字符串。
- 输入校验使用 `strpos` 取反且未严格判断 `=== false`。
- 后续用 SimpleXML/DOM 解析该 XML 并据其做认证或业务判断。

## 利用步骤

1. 观察登录请求参数（username/password）与封包结构。
2. 在用户名首位放 `<`，构造 `user=<"><injected-tag property="&pass=<injected-tag>` 之类的串，使 `!strpos('<')` 为真、引号闭合属性并引入新标签。
3. 服务端拼出的 XML 结构被改变，SimpleXMLElement 解析后认证字段被攻击者控制（登录绕过/注入额外属性）。

## PoC

```http
POST /login.php HTTP/1.1
Content-Type: application/x-www-form-urlencoded

username=<"><injected-tag property="&password=<injected-tag>
```

拼出的 XML：

```xml
<?xml version="1.0"?><user v="<"><injected-tag property=""/><pass v="<injected-tag"/>
```

## 变体与关联

- 变体：检查 `strpos` 结果用 `== 0`、`!strpos`、`if (strpos(...))` 等写法都可能颠倒黑白；字符串在首位/中间/不存在三种返回值是审计重点。
- 关联：WAF 黑名单用 `strpos` 判真假被首位绕过的卡；XML 注入/XXE（拼接进 SimpleXMLElement 后还可尝试实体注入）。
- 防御：改用 `str_contains`（PHP 8）/`strpos(...) !== false`，并输出侧做 XML 实体编码（`htmlspecialchars(..., ENT_XML1)`），不要用字符串拼接构造 XML。

## 检测与防御

- 检测：登录参数以 `<` 开头或含 `"><`、`<injected` 等结构；源审 `strpos` 取反/`==` 判断位置。
- 防御：输入校验明确 `strpos(...) !== false`；XML 用 DOMDocument/SimpleXML 构造节点并设置文本值；对用户名密码做严格字符白名单。
