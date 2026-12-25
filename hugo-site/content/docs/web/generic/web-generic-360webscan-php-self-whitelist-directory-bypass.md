---
id: web-generic-360webscan-php-self-whitelist-directory-bypass
title: 360webscan 目录白名单判定读取 $_SERVER['PHP_SELF']：在任意脚本路径后追加 /admin（PATH_INFO）命中白名单正则，整个请求跳过 WAF 检查
type: scenario
domain: web
path: web/generic
technique: waf-360webscan-php-self-whitelist-pathinfo-bypass
tags:
- php
- waf-bypass
- 360webscan
- whitelist
- php-self
- path-info
- xss
- sqli
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1410
  verified_at: '2026-12-20T06:36:34+08:00'
  notes: 已对照原文全文与截图核对：webscan_white() 取 $_SERVER['PHP_SELF'] 做 preg_match（/is）白名单正则、命中 return false 的代码与截图一致；webscan_cache.php 默认 $webscan_white_directory='admin|\/dede\/' 及注释（网址带 admin /dede/ 放行）与截图一致；安装方式 require_once(DOCUMENT_ROOT.'/360safe/360webscan.php')、拦截页文案「输入内容存在危险字符，安全起见，已被本站拦截」与截图一致；/index.php/admin?test=<script>alert(1)</script> 不再拦截（返回站点自身 404 页，图中标注 /admin 绕过）与截图一致。卡片如实说明 404 现象与需配合 CMS 伪静态/PATH_INFO 路由才能送达应用的边界，confidence=medium 合理；新版改 SCRIPT_NAME 的修复与原文一致；原文无受影响版本区间表述，未设 affected_versions
url: /docs/web/generic/web-generic-360webscan-php-self-whitelist-directory-bypass/
draft: false
kb_aliases:
- 360webscan 白名单绕过
- PHP_SELF 伪造白名单目录
- webscan_white 绕过
- webscan_white_directory
- PATH_INFO 白名单绕过
- 360webscan 防护失效
---

## 一句话结论

历史版本 360webscan 的白名单函数 `webscan_white()` 直接拿 `$_SERVER['PHP_SELF']` 作为 `$url_path` 做正则匹配，而 `PHP_SELF` 含可控的 PATH_INFO；其默认目录白名单 `$webscan_white_directory = 'admin|\/dede\/'` 仅做 `/正则/is` 子串匹配。于是把任意请求改成 `/index.php/admin?test=<script>alert(1)</script>`，`PHP_SELF` 中出现 `admin` 即命中白名单返回「放行」，WAF 对该请求里的 XSS/SQLi 载荷不再拦截；配合目标 CMS/伪静态的 PATH_INFO 路由即可把载荷送达应用。

## 原理

- **360webscan 的接入方式**：防护脚本（`360safe/360webscan.php`）可挂到任意 PHP 站点，在全局文件里 `require_once($_SERVER['DOCUMENT_ROOT'].'/360safe/360webscan.php')` 即可对所有请求生效；正常会对 GET/POST/COOKIE/Referer 等做正则黑名单检查，命中即输出「输入内容存在危险字符，安全起见，已被本站拦截」。
- **白名单判定来源错误**：旧版 `webscan_white($webscan_white_name,$webscan_white_url)` 中：
  ```php
  $url_path = $_SERVER['PHP_SELF'];
  $url_var  = $_SERVER['QUERY_STRING'];
  if (preg_match("/".$webscan_white_name."/is", $url_path) == 1 && !empty($webscan_white_name)) {
      return false;   // 命中目录白名单 -> 放行
  }
  ```
  `$url_path` 不做任何验证/过滤，而 `PHP_SELF` = 脚本路径 + PATH_INFO，PATH_INFO 完全由攻击者构造。
- **默认白名单里就有 admin**：`webscan_cache.php` 默认 `$webscan_white_directory='admin|\/dede\/'`（后台操作放行，注释说明「网址带 admin /dede/ 放行」）。正则 `admin|\/dede\/` 在 `PHP_SELF` 中匹配到 `admin` 子串即命中 → `webscan_white()` 返回 false，调用方跳过整段 `webscan_stopAttack()` 检查。
- **构造方式**：请求 `http://site/index.php/admin?test=<script>alert(1)</script>`；服务器把 `/admin` 作为 PATH_INFO 放入 `PHP_SELF`（`/index.php/admin`），命中 `admin` 白名单，WAF 不拦截。原文实测同站 `index.php?test=<script>...` 被拦截，而加上 `/admin` 后不再出现拦截页（返回站点的 404 页）。
- **为什么原文看到 404 仍算绕过**：WAF 检查已被整体跳过（不再返回拦截页），只是演示站点没有把 `/index.php/admin` 路由到 index.php；原文指出配合某些 CMS 或 PHP 系统的伪静态/PATH_INFO 特性（`index.php/xxx` 仍由 index.php 处理），载荷就会进入应用执行（XSS、SQLi 等均可）。
- **修复**：新版 360webscan 改用 `$_SERVER['SCRIPT_NAME']` 代替 `PHP_SELF`（后者不含 PATH_INFO，无法伪造目录）；任何白名单判定都不应用可被路径注入的变量。

## 触发条件

- 目标站点使用存在该问题的旧版 360webscan（或同源 fork），且全局引入脚本生效。
- `$webscan_white_directory` 保留默认值（含 `admin`、`/dede/` 等）或配置了其它可出现在 URL 路径中的关键字。
- Web 服务器允许在脚本后附加 PATH_INFO（`/index.php/admin` 路由到 index.php），目标 CMS/伪静态规则会把此类路径交给应用处理（或能触达其它解析 PATH_INFO 的入口）。
- 攻击者可控制请求路径（任意 HTTP 客户端即可），不需要认证。

## 利用步骤

1. 确认目标安装了 360webscan：访问带明显恶意 payload 的参数（如 `?test=<script>alert(1)</script>`）观察是否弹出「输入内容存在危险字符…」拦截页。
2. 获取/确认旧版脚本与默认白名单：查看 `360safe/360webscan.php` 的 `webscan_white()` 是否取 `$_SERVER['PHP_SELF']`、`webscan_cache.php` 的 `$webscan_white_directory` 是否含 `admin`/`\/dede\/` 等。
3. 构造带白名单目录的 PATH_INFO 路径，把原恶意参数原样保留：
   `http://target/index.php/admin?test=<script>alert(1)</script>`（或 `/index.php/dede/...`）。
4. 观察响应：不再出现 WAF 拦截页（原文为站点自身 404）；说明 `webscan_white()` 已放行、检查被跳过。
5. 选择目标会路由到应用的 PATH_INFO 形态（依赖 CMS 伪静态/rewrite，或换成也会读取 PHP_SELF 的其它漏洞入口）投递 XSS/SQLi 等载荷完成利用。
6. 验证：对照不带 `/admin` 的同参数请求仍被拦截，带 `/admin` 的请求无拦截。

## PoC

```http
### 被拦截（基线）
GET /index.php?test=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1
Host: target
# 响应：输入内容存在危险字符，安全起见，已被本站拦截

### PATH_INFO 追加白名单目录后不再拦截
GET /index.php/admin?test=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1
Host: target
# 响应：站点页面/404（无 WAF 拦截页）；PHP_SELF=/index.php/admin 命中 admin 白名单
```

```php
// 旧版 360webscan 关键代码（webscan_white，原文截图）
function webscan_white($webscan_white_name,$webscan_white_url=array()) {
    $url_path=$_SERVER['PHP_SELF'];        // 未过滤，含 PATH_INFO
    $url_var=$_SERVER['QUERY_STRING'];
    if (preg_match("/".$webscan_white_name."/is", $url_path) == 1 && !empty($webscan_white_name)) {
        return false;                       // 命中目录白名单 -> 放行整请求
    }
    foreach ($webscan_white_url as $key => $value) {
        if(!empty($url_var)&&!empty($value)) {
            if (stristr($url_path,$key)&&stristr($url_var,$value)) { return false; }
        }
        elseif (empty($url_var)&&empty($value)) {
            if (stristr($url_path,$key)) { return false; }
        }
    }
    return true;
}
// webscan_cache.php 默认：$webscan_white_directory='admin|\/dede\/';
```

## 变体与关联

- **关联**：[[web-generic-sqli-360webscan-whitelist-url-bypass]]（另一条白名单分支：`webscan_white_url` 登记的后台接口被整体放行后在其注入点做 SQLi；本卡是攻击者用 PATH_INFO 伪造命中 `webscan_white_directory` 目录正则，不依赖任何已登记接口）；[[web-generic-sqli-360webscan-stacked-outfile-webshell]]（360webscan 正则黑名单缺口）；[[web-generic-open-redirect-php-self-path-info-double-decode]]（同源 PHP_SELF/PATH_INFO 可控问题）。
- **变体**：利用 `webscan_white_name` 正则中的其它关键字（如 `/dede/`）；配合 `webscan_white_url` 分支的 `stristr($url_path,$key)` 也会被 PATH_INFO 伪造（如路径里塞 `index.php`）；新版本改用 `SCRIPT_NAME` 后此路径失效。
- **边界**：新版 360webscan（SCRIPT_NAME）、服务器不接受 PATH_INFO、或目标不会把 `/index.php/admin` 路由到应用时，载荷虽过 WAF 但无法被执行。

## 检测与防御

- **检测**：访问日志中同一来源出现形如 `/index.php/admin?...`、`/index.php/dede/...` 的异常 PATH_INFO 路径携带 XSS/SQLi 关键字；同参数请求带/不带白名单目录的响应差异；WAF 拦截页出现率与 `$_SERVER['PHP_SELF']` 含白名单关键字的请求相关。
- **防御**：升级 360webscan（新版白名单判定改用 `$_SERVER['SCRIPT_NAME']`）；自研 WAF 不要用 `PHP_SELF`/任意可控变量做白名单判定；关闭/限制 PATH_INFO；对带 PATH_INFO 的请求先规范化再检测；对白名单目录外的路径与所有参数统一做检测。
