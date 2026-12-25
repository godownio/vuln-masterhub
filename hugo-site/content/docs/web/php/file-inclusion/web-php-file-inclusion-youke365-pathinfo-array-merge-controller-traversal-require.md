---
id: web-php-file-inclusion-youke365-pathinfo-array-merge-controller-traversal-require
title: YOUKE365 getParamByPathinfo 路由参数覆盖：array_merge($tmp,$_POST,$data,$path_param) 中 QUERY_STRING 解析的 $path_param 最后合并，?controller=../../data/static/advers 盖掉路径推导的 controller 并 require 路径穿越包含
type: scenario
domain: web
path: web/php/file-inclusion
technique: youke365-pathinfo-array-merge-controller-traversal-require
tags:
- php
- file-inclusion
- routing
- code-audit
- cms
- youke365
- array-merge
- controller-traversal
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1443
  verified_at: '2026-12-20T22:34:36+08:00'
  notes: 已对照原文与图14-22核对：getParamByPathinfo 由 REQUEST_URI 路径拆 part0 推导 module/controller（/ 分割不能带 ..），QUERY_STRING 解析为 path_param，array_merge($tmp,$_GET/$_POST,$data,$path_param) 中 path_param 最后覆盖 controller；controller_path=ROOT_PATH.APP_PATH.__MODULE__."/controller/".__CONTROLLER__.".php" 后 is_file+require；图22 实测 /home/weblink.html?controller=../../data/static/advers 命中缓存文件并回显 phpinfo（PHP 7.0.12）。原文未给受影响版本，未设 affected_versions；作者/团队名未入卡。
url: /docs/web/php/file-inclusion/web-php-file-inclusion-youke365-pathinfo-array-merge-controller-traversal-require/
draft: false
kb_aliases:
- YOUKE365 路由覆盖
- getParamByPathinfo
- array_merge 参数覆盖 controller
- path_param 覆盖 controller
- controller 路径穿越 require
- pathinfo 路由任意文件包含
- QUERY_STRING 覆盖路由参数
---

## 一句话结论

YOUKE365 的 `getParamByPathinfo()` 把 REQUEST_URI 中 `.html` 前的路径按 `/` 拆成 `$part0` 推导 module/controller，又把 QUERY_STRING 按 `&`/`=` 解析成 `$path_param`；随后 `$data = array_merge($tmp, $_GET/$_POST, $data, $path_param)` 中 `$path_param` 排在最后，同键覆盖前面由路径推导的 controller，因此 `?controller=../../data/static/advers` 可让 `$controller_path = ROOT_PATH.APP_PATH.__MODULE__.'/controller/'.__CONTROLLER__.'.php'` 发生路径穿越并被 `require()`，实现单入口下的任意 `.php` 文件包含（并让被包含文件里的 `defined('IN_YOUKE365')` 守卫自然通过）。

## 原理

- **路径解析**（`core/start.php` getParamByPathinfo）：`$request_url = trim($_SERVER['REQUEST_URI'], '/')`；`trim($request_url,'/')` 必须含 `.` 加 `self::$url_html_suffix`（默认 html），否则 `return false`；`$part0 = str_replace(strstr($request_url, '.html'), '', $request_url)` 截掉 `.html` 及之后内容，再 `explode('/', trim($part0,'/'))` 按 `/` 分割 —— 所以 URL 路径部分无法携带 `/` 做穿越。
- **QUERY_STRING 解析**：`$part1 = explode('&', $_SERVER['QUERY_STRING'])`，对每项 `explode('=', $v)`，`count($arr)==2` 才写入 `$path_param[$arr[0]] = $arr[1]`，否则把 `$path_param` 清空；这里只按 `&` 与 `=` 切分，值里的 `/` 与 `..` 原样保留。
- **模块/控制器推导**：`$part = str_replace('.html','',$part0)`；`krsort($part)` 后 `$data['module'] = array_pop($part)`、`$data['controller'] = array_pop($part)`；如 `/home/weblink.html` → module=home、controller=weblink；剩余部分 `ksort` + `array_values` 进 `$part`/`$tmp`。
- **覆盖点**：`switch ($_SERVER['REQUEST_METHOD'])` 的 GET 分支 `$data = array_merge($tmp, $_GET, $data, $path_param);`、POST 分支 `$data = array_merge($tmp, $_POST, $data, $path_param);`。PHP `array_merge` 对相同的字符串键以后面的数组为准 → 来自 QUERY_STRING 的 `$path_param` 优先级最高，可覆盖 `$data['controller']`。
- **包含点**：`$controller_path = ROOT_PATH.APP_PATH.__MODULE__.'/controller/'.__CONTROLLER__.'.php'; if (is_file($controller_path)) { require($controller_path); }`，`__CONTROLLER__` 即被覆盖后的 controller。
- **为什么能包含缓存文件**：`/home/weblink.html?controller=../../data/static/advers` → controller_path 落到 `data/static/advers.php`；被包含的缓存文件首部 `if (!defined('IN_YOUKE365')) exit('Access Denied');` 因为当前是 CMS 入口、`IN_YOUKE365` 已定义而放行 —— 入口常量守卫不是安全边界；缓存文件里由广告 `adver_etips` 注入的 PHP（phpinfo/webshell）随 include 执行。
- **为什么路径里不能直接放 `..`**：`$part0` 被 `/` 切分，`../` 会被拆成独立段；而 `$path_param` 来自 QUERY_STRING 不经过 `/` 分割，又有 array_merge 的优先级，所以 `?controller=../../...` 是唯一可行的注入通道。

## 触发条件

- 应用使用该 pathinfo 路由（URL 必须以 `.html` 结尾，否则 getParamByPathinfo 返回 false）。
- `$data` 经 `array_merge($tmp, $_GET/$_POST, $data, $path_param)` 合并，且 `$path_param` 在最后。
- controller 值直接拼接进 controller 文件路径，并有 `is_file` + `require`。
- 要 getshell 时还需要一个内容可控、`.php` 后缀的文件（如缓存注入文件）。

## 利用步骤

1. 访问 `/home/weblink.html` 确认路由工作（module=home，controller=weblink）。
2. 读 getParamByPathinfo：`$part0` 被 `/` 分割，URL 路径里不能放 `..`；但 QUERY_STRING 解析出的 `$path_param` 在 array_merge 最后，可覆盖 controller。
3. 先完成缓存文件写入（见关联卡：`data/static/advers.php` 中注入 `phpinfo()`）。
4. 请求 `/home/weblink.html?controller=../../data/static/advers`；`$path_param['controller']='../../data/static/advers'` 覆盖 `$data['controller']`。
5. controller_path 解析到 `data/static/advers.php`，`is_file` 通过后被 `require`；入口已定义 `IN_YOUKE365`，缓存守卫放行，`phpinfo()` 执行。
6. 把缓存中的代码换成 webshell 即可 getshell。

## PoC

```text
# 1) 正常路由
GET /home/weblink.html HTTP/1.1

# 2) controller 参数覆盖 + 路径穿越（配合已注入 phpinfo() 的缓存文件）
GET /home/weblink.html?controller=../../data/static/advers HTTP/1.1
Host: 127.0.0.1

→ 响应为 phpinfo() 页面（PHP Version 7.0.12）
```

POST 请求同理：`controller=../../data/static/advers` 放在 body，`$path_param` 仍从 QUERY_STRING 解析（POST 分支同样把 `$path_param` 排最后）。

## 变体与关联

- 前置写入链：[[web-php-rce-youke365-adver-etips-unescaped-cache-php-array-code-injection]]（adver_etips 注入 data/static/advers.php 的 PHP 代码）。
- 同手法（单入口 CMS 常量守卫 + 参数穿越 include）：[[web-php-file-inclusion-single-entry-action-param-traversal-ueditor]]（action 参数 + in_mx 常量守卫，与本卡同类的另一个实现）。
- 相关：[[web-php-file-inclusion-thinkphp51-module-backslash-config-include]]（模块名穿越 include）、[[web-php-framework-thinkphp-build-module-name-code-injection-controller-include]]（controller 文件 include）。
- 变体：`$path_param` 的键可指定 `controller`（也可指定 `module` 影响 `__MODULE__`，但 controller 已足够）；GET 与 POST 的合并都让 `$path_param` 最后生效；若路由不接受 `.html` 后缀则 getParamByPathinfo 早退，需要另找 include 点。
- 边界：若 array_merge 顺序调整（`$path_param` 在 `$data` 前）、controller 做白名单/过滤、或目标路径 `is_file` 失败，则链不成立。

## 检测与防御

- 检测：URL 同时含 `.html` 与 `controller=../` 等参数；对正常控制器路径叠加 `../` 的请求；缓存文件 `data/static/*.php` 被访问/修改。
- 防御：对 controller/module 做白名单（只允许字母数字下划线）或映射表；不要让 QUERY_STRING 解析出的参数覆盖路由推导结果（合并顺序或键白名单）；拼接 include 路径前 `basename`/`realpath` 校验在 controller 目录内；缓存文件加随机后缀或移出 Web 根；不要把 `defined()` 常量守卫当安全边界（被包含时必然已定义）。
