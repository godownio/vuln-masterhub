---
id: web-php-file-inclusion-accept-language-str-replace-dotdot-require-once
title: PHP 语言包 require_once('/lang/'.$lang) 仅 str_replace('../','') 单趟过滤：Accept-Language 头传 ....// 或 ..././ 经替换还原 ../ 实现任意文件包含
type: scenario
domain: web
path: web/php/file-inclusion
technique: accept-language-str-replace-dotdot-singlepass-require-once-lfi
tags:
- php
- file-inclusion
- lfi
- path-traversal
- filter-bypass
- double-write
- http-header
- require-once
- code-audit
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1438
  verified_at: '2026-12-20T19:31:37+08:00'
  notes: 已对照原文及图片核对：示例代码 LanguageManager（HTTP_ACCEPT_LANGUAGE 经 str_replace('../','') 后进 require_once('/lang/'.)）与原文一致，....// 与 ..././ 还原 ../ 成立；原文为代码片段分析，未运行 PoC；无受影响版本表述，未设 affected_versions
url: /docs/web/php/file-inclusion/web-php-file-inclusion-accept-language-str-replace-dotdot-require-once/
draft: false
kb_aliases:
- Accept-Language 任意文件包含
- Accept-Language LFI
- str_replace('../','') 单趟绕过
- '....// 绕过 ../ 过滤'
- '..././ 绕过 ../ 过滤'
- require_once 语言包 目录穿越
- LanguageManager require_once
- str_replace 单趟替换 路径穿越 包含
---

## 一句话结论

`require_once("/lang/$sanitizedLang")` 的 `$sanitizedLang` 直接来自 `$_SERVER['HTTP_ACCEPT_LANGUAGE']`，只经过 `str_replace('../', '', $language)` 一次非递归替换；在 Accept-Language 头里传 `....//` 或 `..././`，被删掉的 `../` 字面量会让剩下的碎片重新拼回 `../`，于是 `/lang/` 前缀后的路径可目录穿越，require_once 包含任意文件（包含非 PHP 文件即回显内容，包含 PHP 文件即执行）。根因是「str_replace 单趟、不递归、不重叠地替换字面量」，不能当作路径穿越过滤。

## 原理

- **示例代码（原文漏洞解析用的代码）**：`LanguageManager::loadLanguage()` 先调用 `getBrowserLanguage()` 取 `$_SERVER['HTTP_ACCEPT_LANGUAGE'] ?? 'en'`，再交给 `sanitizeLanguage()` 做 `str_replace('../', '', $language)`，最后 `require_once("/lang/$sanitizedLang")`。
- **str_replace 的语义**：对 subject 从左到右扫描一遍，每命中一次 search 就把这一段替换掉，替换产生的字符不会再被同一模式重新匹配（不递归、不重叠）。因此它只删得掉「一次性写出的 `../`」，删不掉「替换后拼出来的 `../`」。
- **`....//` 的还原**：`....//` 第 3 个字符起恰好出现一次 `../`，被删后剩下 `..` 与 `/`，拼回 `../`。
- **`..././` 的还原**：`..././` 第 2 个字符起恰好出现一次 `../`，被删后剩下首字符 `.`、`./` 中的 `.` 与末尾 `/`，同样拼回 `../`。
- **为什么能穿越**：`sanitizeLanguage()` 的返回值原样拼进 `require_once("/lang/$sanitizedLang")`；用若干个 `....//` 叠出多层 `../` 即可从 `/lang/` 退出到任意目录。require_once 对非 PHP 文件会把内容直接输出（任意文件读取），对 PHP 文件会按 PHP 执行（配合可写文件/日志等写入点可进一步 RCE）。
- **入口是请求头**：`Accept-Language` 完全由客户端控制；审计时“语言偏好、展示文案”的取值往往被视为无害，但一旦拼进 include/require 路径就等同于用户输入。

## 触发条件

- 代码把 HTTP 请求头（如 `Accept-Language`，对应 `$_SERVER['HTTP_ACCEPT_LANGUAGE']`）或其它客户端可控字符串拼进 include/require 的路径（示例为 `/lang/$lang`）。
- 路径过滤是 `str_replace('../', '', ...)` 这类单趟字面量替换（数组多模式写法 `str_replace(array('../','./'), '', ...)` 同样是单趟，可用 `.....///` 还原 `../`，见变体）。
- PHP 未启用 `open_basedir` 限制到固定目录，目标文件对 Web 进程可读；示例代码使用 `??` 运算符，需 PHP 7.0+。
- `require_once` 目标路径可解析（`/lang/` 目录存在或相对路径层数按实际目录深度调整）。

## 利用步骤

1. 代码审计定位：找 include/require/require_once 的路径近旁出现 `$_SERVER['HTTP_*']`、`getenv()`、`apache_request_headers()` 等客户端可控值的代码（多语言包加载的 `require_once("/lang/$lang")` 是典型形态）。
2. 看过滤写法：若只有 `str_replace('../', '', $x)` 单趟替换，准备 `....//` 或 `..././`；若是 `str_replace(array('../','./'), '', $x)`，准备 `.....///`。
3. 构造请求：把 payload 写进 `Accept-Language` 请求头（层数按 `/lang/` 到目标的目录深度调整），例如 `Accept-Language: ....//....//....//....//....//etc/passwd`。
4. 观察响应：require_once 包含非 PHP 文件会直接输出文件内容；包含 PHP 文件则执行（可能无回显）。若无回显可看报错路径、耗时等差异。
5. 读到配置/凭据后按环境继续；若存在可控制的写入文件（上传、日志、session），包含该文件即可执行代码。

## PoC

示例代码（原文）：

```php
<?php
class LanguageManager
{
    public function loadLanguage()
    {
        $lang = $this->getBrowserLanguage();
        $sanitizedLang = $this->sanitizeLanguage($lang);
        require_once("/lang/$sanitizedLang");
    }

    private function getBrowserLanguage()
    {
        $lang = $_SERVER['HTTP_ACCEPT_LANGUAGE'] ?? 'en';
        return $lang;
    }

    private function sanitizeLanguage($language)
    {
        return str_replace('../', '', $language);
    }
}
(new LanguageManager())->loadLanguage();
```

绕过用的 payload 片段（原文给出两种）：

```text
....//
..././

// 例：请求头带 payload（5 个 ....// → 5 个 ../，层数按实际目录深度调整）
Accept-Language: ....//....//....//....//....//etc/passwd
// 过滤后：../../../../../etc/passwd
// require_once("/lang/../../../../../etc/passwd")
```

## 变体与关联

- **双模式单趟替换**：`str_replace(array('../','./'), '', $_GET['dir'])` 会先删一遍 `../` 再删一遍 `./`；输入 `.....///` 先变 `...//` 再变 `../`，同样还原穿越。真实实例是 MetInfo 6.0.0 的 `old_thumb.class.php::doshow()`（`readfile($dir)`，且 `strstr(str_replace($_M['url']['site'], '', $dir), 'http')` 门要求过滤后仍含 `http`，payload `.....///http/.....///.....///.....///.....///etc/passwd` → `../http/../../../../etc/passwd`），见 [[web-generic-file-inclusion-metinfo-thumb-dir-config-read]]。
- **其它单趟替换绕过写法**：`.../...//` 双写（[[web-generic-file-inclusion-singlepass-dotdot-replace-doublewrite-deldir]]）、上传文件名 `..././` 绕过（[[web-generic-file-upload-single-replace-dotdot-bypass]]）、Go 的 `strings.NewReplacer` 单趟替换（[[web-generic-file-inclusion-go-newreplacer-dotdot-doublewrite-bypass]]）。
- **同类「请求头进 include」**：ThinkPHP 5.1 多语言 `lang` 参数/Cookie/Accept-Language 进入 `Lang::load` 的 include（[[web-php-file-inclusion-thinkphp5-lang-switch-on-loadlangpack-traversal-include]]）。
- **边界**：过滤改成 `str_replace('..', '', ...)`、循环替换到不变、`preg_replace`、或规范化后将 `realpath` 限定在白名单目录内都会使本绕过失效；`open_basedir` 限制到固定目录时也读不到目标。

## 检测与防御

- 修复：语言包名不要直接拼路径，改用白名单（`en`、`zh-CN` 等固定取值枚举）或 `basename()` + 白名单；若必须拼路径，规范化为绝对路径后用 `realpath()` 校验仍在允许目录内。
- 需要加载远程 URL 的场景（如缩略图加载远程图片）用协议白名单严格校验（原文修复示例：先用 `stripos($dir, 'http://')===0 or stripos($dir, 'https://')===0` 判断，只放行 http(s) 地址，其余 `die("Hacker found!")`），并注意不要用会破坏合法功能的 `str_replace(array('..','//'), '', ...)` 硬拦。
- 检测：WAF/访问日志关注 `Accept-Language`、`User-Agent` 等头中出现 `../`、`....//`、`..././`、`.....///`、`%2e%2e` 等穿越特征；代码审计规则可搜 `$_SERVER['HTTP_ACCEPT_LANGUAGE']` 与 `str_replace('../'` 出现在 require/include 附近。
- 加固：`open_basedir` 限定到站点目录；Web 进程最小权限；把请求头取值做长度和字符集白名单（如 `[A-Za-z0-9_-]+`）。
