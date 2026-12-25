---
id: web-generic-xss-livezilla-mobile-accept-language-header
title: LiveZilla mobile/index.php 把 Accept-Language 头反射进 JS：$language 未过滤 echo 进 detectedLanguage 变量导致 XSS
type: scenario
domain: web
path: web/generic/xss
technique: livezilla-mobile-accept-language-header-js-xss
tags:
- php
- livezilla
- xss
- reflected
- header
- accept-language
- product
cve: []
severity: medium
confidence: medium
status: verified
affected_versions: LiveZilla Server before 8.0.1.1（8.0.1.0 及更低）
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1287
  verified_at: '2026-12-15T05:25:06+08:00'
  notes: 已对照原文及 23 张图核对：mobile/index.php 第84行 var detectedLanguage = <?php echo '"'.$language.'"'; ?>（图09）、$_SERVER['HTTP_ACCEPT_LANGUAGE'] → explode(',') → strtolower([0])（图10）、8.0.1.1 补丁 $LANGUAGES 白名单（图11）均与原文一致；原文未给 payload，卡内已如实标注并给出不含逗号的推导示例。affected_versions 初稿 before 8.0.1.1（8.0.1.0 及更低）与原文一致未改动；dedup rec=new，库内无 Accept-Language 头反射 XSS 卡；无 sources 字段，路径合法。未验证点：PoC 未复跑。
url: /docs/web/generic/xss/web-generic-xss-livezilla-mobile-accept-language-header/
draft: false
kb_aliases:
- LiveZilla XSS
- FG-VD-19-083
- Accept-Language XSS
- HTTP 头反射 XSS
- mobile/index.php XSS
- detectedLanguage 注入
---

## 一句话结论

LiveZilla Server 8.0.1.0 及更低的 `mobile/index.php` 从 `$_SERVER['HTTP_ACCEPT_LANGUAGE']` 取语言（`$language = $_SERVER['HTTP_ACCEPT_LANGUAGE']; $language = explode(',', $language); $language = strtolower($language[0]);`），随后在第 84 行的 `<script>` 中直接 `var detectedLanguage = <?php echo '"'.$language.'"'; ?>;`，没有转义或白名单；篡改请求的 Accept-Language 头（MITM 或浏览器扩展）即可闭合 JS 字符串注入脚本，在受害者浏览器执行 JS。

## 原理

- **取值**：`$language = $_SERVER['HTTP_ACCEPT_LANGUAGE']; $language = explode(',', $language); $language = strtolower($language[0]);`——取头部第一个语言标签并转小写，无任何字符过滤。
- **输出**：mobile/index.php 第 82-85 行 `<script type="text/javascript"> var translationData = <?php echo $jsLanguageData; ?>; var detectedLanguage = <?php echo '"'.$language.'"'; ?>; var logit = function(myString) { ...`——`$language` 被一对双引号包着塞进 JS 字符串，头里的 `"` 未转义，可先闭合字符串再接 JS 语句（`//` 注释尾部）。
- **限制**：`explode(',')` 只取第一个逗号前的分段 → payload 不能含逗号；`strtolower` 会把 payload 变小写（`alert/prompt/eval` 等本就小写，可用）。
- **触发方式**：Accept-Language 属于用户浏览器发起请求时带上的头，普通受害者不会主动带攻击串；原文说明需 MITM 或能修改请求头的浏览器扩展，把恶意 Accept-Language 注入到受害者对 mobile/index.php 的请求中，脚本才在其浏览器执行（反射型，且需控制请求头）。
- **修复**：8.0.1.1 先判断 `if(!isset($LANGUAGES[strtoupper($language)])) { ... $language = "en"; }`（语言白名单），旧的部分校验代码被注释掉。

## 触发条件

- LiveZilla Server before 8.0.1.1（8.0.1.0 及更低），可访问 `mobile/index.php`。
- 能控制受害者浏览器访问该页面时的 Accept-Language 头（MITM / 恶意扩展 / 攻击者自测）。
- 响应 HTML 的 `<script>` 中被双引号包裹输出 `$language`。

## 利用步骤

1. 访问 `mobile/index.php`，确认返回的 `<script>` 中 `detectedLanguage` 来自 Accept-Language。
2. 构造不含逗号的闭合 payload：`"` 闭合 JS 字符串，接入 `prompt(1);//` 等，例如 `Accept-Language: ";prompt(1);//`。
3. 通过 MITM 或修改请求头的方式让受害者的请求带上该值，打开页面即执行 JS。
4. 修复对照：8.0.1.1 后非白名单语言一律返回 `en`。

## PoC

原文未给 payload（仅给代码与补丁截图）；按代码推导示例：

```http
GET /livezilla/mobile/index.php HTTP/1.1
Host: target
Accept-Language: ";prompt(1);//
```

说明：payload 不能含逗号、会被 strtolower 小写化；需受害者请求头被改写后才生效。

## 变体与关联

- 同产品其他 XSS：[[web-generic-xss-livezilla-chat-create-ticket-stored]]（访客聊天消息 → 管理员 Create Ticket 弹窗，存储型）、[[web-generic-xss-livezilla-ticket-subject-placeholder]]（ticket.php 的 $subject 占位符）。
- 同类“请求头/输入未转义直接拼进 JS 字符串”的反射 XSS：与页面其它 JSON/JS 输出点（`translationData`）一并审计；本卡的特殊点是输入来自 Accept-Language 而非普通参数。
- 边界：只能自打或配合 MITM/改头扩展；有 CSP 时可能被限制。

## 检测与防御

- 修复：语言代码白名单校验（如 8.0.1.1 的 `$LANGUAGES` 检查，不在名单置 `en`）；输出到 JS 用 `json_encode()`（带引号与转义）而不是字符串拼接；升级 LiveZilla 至 8.0.1.1+。
- 检测：Accept-Language 头含 `"`、`;`、`(` 等异常字符；日志中该头异常值伴随对 mobile/index.php 的访问。
- 防御：响应加 CSP；WAF 拦异常 Accept-Language；敏感页面避免依赖头部输出。
