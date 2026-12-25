---
id: web-generic-xss-firefox-redirect-invalid-port-body-render
title: 'Firefox 因 Location 目标端口非法（:0）不执行跳转：header(''Location: ...'') 同响应体里的单引号属性反射得以渲染，构成反射 XSS'
type: scenario
domain: web
path: web/generic/xss
technique: firefox-invalid-port-location-redirect-body-render-xss
tags:
- xss
- firefox
- location
- open-redirect
- reflected-xss
- browser-quirk
- header-injection
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1510
  verified_at: '2026-12-22T07:00:19+08:00'
  notes: 已对照原文核对：Location 过滤 %00/%0d/%0a、href 单引号属性回显、:0 端口下 Firefox 不跳转而渲染 body 与 payload 均与原文一致；外链图未本地化
url: /docs/web/generic/xss/web-generic-xss-firefox-redirect-invalid-port-body-render/
draft: false
kb_aliases:
- Firefox 端口 0 不跳转
- Location 跳转绕过
- 重定向不生效 XSS
- response body 渲染 XSS
- header Location 反射 XSS
---

## 一句话结论

页面先 `header("Location: ".$url)` 跳转、又在同响应体里把同一个 `$url` 拼进 `<a href='...'>` 时，正常浏览器收到 3xx 就跳走、body 不会被渲染；把目标 URL 的端口写成 `:0`（小于 80 的非法端口）后，Firefox 不会执行这次跳转，转而渲染当前响应体——`$url` 中 `:0/` 之后的 `'` 闭合 href 属性，注入 `<img src=1 onerror=alert(document.domain)>`，形成目标源反射 XSS。

## 原理

- **端点形态**：`$url` 先去掉 `%00`、`%0d`、`%0a`（防 CRLF 注入），再 `header("Location: ".$url)`；同页 HTML 还有 `<a href='<?php echo $url;?>'>如果跳转失败请点我</a>`。
- **正常路径**：浏览器收到 `Location` 3xx 就跳转，响应体不被解析，所以反射进 href 的 HTML 不会执行（这就是该页面的天然防护）。
- **Firefox 的例外**：原文观察到，`Location` 的 URL 端口小于 80（如 `http://host:0/...`）时，Firefox 不跟随这次跳转，而是渲染当前响应体。
- **闭合方式**：payload `http://baidu.example:0/'%3E<img src=1 onerror=alert(document.domain)><a>`（URL 解码后为 `http://baidu.example:0/'><img src=1 onerror=alert(document.domain)><a>`）：
  - `:0/` 让 Firefox 拒绝跳转；
  - `'` 提前闭合单引号 `href` 属性；
  - `>` 结束 `<a>` 开始标签后插入 `<img ... onerror>`；
  - 末尾 `<a>` 吸收后面遗留的 `<a>` 闭合。
- **为什么过滤没挡住**：`str_replace` 只清了 `%00/%0d/%0a`，没有对 `'`、`>`、`<` 做转义/过滤；`$_GET["url"]` 原样进入 `Location` 与 `href` 两处上下文。

## 触发条件

- 服务端把用户可控字符串原样放进 `Location` 头，并在同一响应的 HTML 里再次输出（单引号属性上下文）。
- 受害者使用 Firefox。
- 服务器发送 `Location` 后仍输出响应体（未 `exit`）。
- `Location` 目标的 URL 端口非法（原文用 `:0`，小于 80）或其它让浏览器不跟随的条件。

## 利用步骤

1. 找既有 `header("Location: ".$_GET[...])` 又在 body 里回显同值的端点（原文 `xss5.php?url=...`）。
2. 用 Firefox 打开 `?url=http://example.com:0/`，确认不跳转、看到“如果跳转失败请点我”的页面。
3. 构造 payload URL：`http://attacker.example:0/'><img src=1 onerror=alert(document.domain)><a>`。
4. 把链接发给 Firefox 受害者，验证 `alert(document.domain)`。
5. 换成读取 Cookie / 同源请求的脚本。

## PoC

```text
http://target.example/xss5.php?url=http://attacker.example:0/'%3E%3Cimg%20src=1%20onerror=alert(document.domain)%3E%3Ca%3E
```

服务端代码（示意）：

```php
$url = str_replace(urldecode('%00'), '', $_GET['url']);
$url = str_replace(urldecode('%0d'), '', $url);
$url = str_replace(urldecode('%0a'), '', $url);
header('Location: ' . $url);
?>
<html><body>
<?php echo "<a href='" . $url . "'>如果跳转失败请点我</a>"; ?>
</body></html>
```

Firefox 不跟随 `:0` 的 Location，渲染 body 时 `href='http://attacker.example:0/'` 被 `'` 闭合，`<img src=1 onerror=alert(document.domain)>` 执行。

## 变体与关联

- 变体：其它导致浏览器不执行 3xx 而渲染 body 的条件（如 `header()` 因换行报错使 Location 未发送）可替代；`Location` 与 body 回显的上下文可以是文本、属性、JS 串。
- 相关：`[[web-generic-xss-php-header-newline-error-content-disposition-bypass]]`（同类“安全头异常未生效 → 响应体被渲染”）、`[[web-generic-xss-rpo-relative-path-overwrite]]` 的解析差异思路。
- 边界：其他浏览器遇到 `:0` 端口仍可能跟随或直接报错；服务端 `header('Location:...')` 后 `exit` 则没有 body 可渲染。

## 检测与防御

- 修复：`Location` 头不要带用户输入（用白名单 ID 映射）；对跳转 URL 做语法校验（scheme/主机/端口），非法则 400；跳转后 `exit`。
- body 里的 `$url` 输出用 `htmlspecialchars($url, ENT_QUOTES, 'UTF-8')`。
- 检测：`Location` 目标含引号、尖括号或非法端口（`:0` 等）；同响应既发 Location 又输出该 URL 的 HTML。
