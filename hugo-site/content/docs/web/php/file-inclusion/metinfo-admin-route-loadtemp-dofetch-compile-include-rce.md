---
id: metinfo-admin-route-loadtemp-dofetch-compile-include-rce
title: Info 类开源 CMS 后台路由参数控制任意模块类加载：loadtemp doviewHtml 的模板路径进 compile/include 导致 getshell（配合 uploadify 白名单上传）
type: scenario
domain: web
path: web/php/file-inclusion
technique: metinfo-route-loadtemp-dofetch-compile-include
tags:
- php
- cms
- file-inclusion
- template
- compile
- rce
- upload
- route
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-09'
updated: '2026-12-09'
verification:
  verified_by: verifier-V1014
  verified_at: '2026-12-09T23:12:01+08:00'
  notes: 已逐张核对全部22张图并对照正文：admin/index.php 的 m/c/a 与 M_NAME 定义、entrance.php 的 M_TYPE=system/M_MODULE=include 分支、load::module/_load_class 的 require_once+call_user_func、loadtemp.class.php 的 doviewHtml(path 取 $_M[form][path])、dofetch→fetch→display→compile→file_put_contents→include 全链一致；据图22复现请求补全精确参数与最小PoC：上传 m=include&c=uploadify&a=doupfile（白名单含 ico，文件内容为 PHP），再 GET admin/index.php?m=include&c=loadtemp&a=doviewHtml&path=../upload/file/<name>.ico，响应回显 phpinfo 证明执行；已修正 path 来源表述（GET query 也可）并删除原无最小PoC的说明。官方补丁未标版本号，affected_versions 不设置。dedup 首候选为卡自身，其余模板包含类卡非同链；dup-scan 无本卡 pair。path 合法、无 sources/URL。未执行文中请求/未跑 PoC。
url: /docs/web/php/file-inclusion/metinfo-admin-route-loadtemp-dofetch-compile-include-rce/
draft: false
kb_aliases:
- 某info开源系统 getshell
- MetInfo 后台 RCE
- admin/index.php m c a
- PATH_OWN_FILE
- loadtemp.class.php
- doviewHtml
- dofetch 模板编译包含
- uploadify doupfile
---

## 一句话结论

该 info 类开源 CMS 的后台入口 `admin/index.php` 用 `m/c/a` 参数控制「加载哪个类文件、调用哪个方法」；当把加载路径限定到 `M_TYPE=system`、`M_MODULE=include` 时，常量 `PATH_OWN_FILE` 被设为 `/app/system/include/module`，`load::module()` 会从该目录按 `a/c` 加载任意 `*.class.php` 并 `call_user_func` 调方法；选 `loadtemp.class.php` 的 `doviewHtml`（路由 `admin/index.php?m=include&c=loadtemp&a=doviewHtml`），其参数 `path`（`$_M['form']['path']`，即请求参数 `path`）一路传到模板引擎 `dofetch → fetch → display → compile`，`compile` 把攻击者指定的文件内容读入并写入 `compileFile`，随后 `display` 对编译文件 `include`，形成任意 PHP 代码执行；再配合 `uploadify.class.php` 的 `doupfile` 可上传白名单后缀文件，二者组合即 getshell。

## 原理

- **入口路由**：`admin/index.php` 通过 `m`、`c`、`a` 等参数决定要加载的模块/类与方法，并把它们写入框架的 `M_TYPE`/`M_MODULE`/`M_NAME` 等状态。
- **常量改写**：`app/system/entrance.php` 中有逻辑：当 `M_TYPE == 'system'` 且 `M_MODULE == 'include'` 时，定义 `PATH_OWN_FILE = PATH_APP.'system/include/module/'`，即 `/app/system/include/module/`。`M_MODULE` 由入口参数传入，`M_NAME` 不赋值时 `M_TYPE` 取默认值 `system`——因此攻击者可通过 `m` 参数把 `PATH_OWN_FILE` 固定到 `/app/system/include/module`。
- **任意类加载**：随后执行 `load::module()`；不带参数时其默认 `$path = ''` 会被置为 `PATH_OWN_FILE`，`$modulename`、`$action` 来自请求参数（`a`/`c`）。`load::_load_class($path, $modulename, $action)` 会加载对应文件、`new` 出类实例并 `call_user_func` 调用方法。`/app/system/include/module/` 下存在 `loadtemp.class.php`，其中有可通过 web 调用的 `doviewHtml` 方法。
- **输入获取**：该自研框架用 `$_M['form']['path']` 这类封装读取用户输入，即请求参数 `path`（复现中经 GET query 传入同样生效），完全可控。
- **模板编译包含（sink）**：`path` 一路传入模板视图 `$view->dofetch($file)`；`fetch` 调用 `display`，`display` 触发 `$this->compile()`。`compile` 会读取传入文件路径的内容并写入 `$this->view->compileFile`；回到 `display` 后对编译文件执行 `include`。若被读取的文件内容包含 PHP 代码（例如上传的白名单后缀文件里写入 `<?php ... ?>`），`include` 时即被执行，形成任意代码执行。
- **上传配合**：`/app/system/include/module/uploadify.class.php` 的 `doupfile` 方法允许上传白名单内后缀的文件（内容不重写），把 PHP 代码放进允许的后缀文件中上传，再用上面的 `dofetch` 让模板引擎去「编译」该上传文件，即可把无害上传变成 RCE。
- **前提**：后台路由与模块类加载可达（后台入口/相应权限），上传接口可用，且 `/app/system/include/module` 下存在可调用的方法（`loadtemp/doviewHtml`）与可写编译目录。

## 触发条件

- 目标为文中该 info 开源系统版本（官方后续发布补丁，未在文中标注具体版本号）。
- 攻击者能访问后台路由入口（`admin/index.php`）并按框架格式构造 `m/c/a` 参数；需要相应后台权限（上传与模块调用均在后台上下文）。
- 可调用 `/app/system/include/module/loadtemp.class.php` 的 `doviewHtml`，`$_M['form']['path']` 可控。
- 模板编译目录可写；或配合 `uploadify` 的 `doupfile` 先上传白名单后缀的含 PHP 代码文件。

## 利用步骤

1. 访问后台入口 `admin/index.php?m=include&c=loadtemp&a=doviewHtml`（常量拼接需通过 `^[A-Za-z0-9_]+$` 校验；`n` 省略时 `M_NAME=index`，`app/index/` 不存在使 `M_TYPE=system`），令 `PATH_OWN_FILE=/app/system/include/module`。
2. `load::_load_class` 从该目录加载 `loadtemp.class.php`，`new` 出实例后 `call_user_func` 调用 `doviewHtml`。
3. 通过请求参数 `path` 指向一个内容可控的文件；若无现成文件，先调用 `uploadify.class.php` 的 `doupfile` 上传后缀在白名单内、内容为 PHP 代码的文件，得到上传路径。
4. `path` 指向该上传文件后，`dofetch→fetch→display→compile` 读取其内容写入编译文件，`display` 随即 `include` 编译文件，PHP 代码执行（getshell）。
5. 官方已发布补丁，验证后应及时升级；审计同类系统时可沿「路由参数→常量/路径→类加载→模板编译→include」链路检查其它 CMS 的等价写法。

## PoC

复现请求（白名单后缀上传 + 模板编译包含，响应回显 phpinfo 证明执行）：

```text
# 1) 上传：白名单后缀 ico，内容为 PHP 代码（doupfile 表单字段）
POST /admin/index.php?m=include&c=uploadify&a=doupfile
is_overwrite=1&formname=file&type=1 + 文件字段 file=1.ico（内容：<?=phpinfo();?>）
# 响应 JSON 返回上传路径（示例）：{"path":"../upload/file/1745740786.ico","append":"false",...}

# 2) 触发：loadtemp 的 doviewHtml 以 path 指向上传文件
GET /admin/index.php?m=include&c=loadtemp&a=doviewHtml&path=../upload/file/1745740786.ico
# 响应中出现 phpinfo() 输出 => compile 写 compileFile 后 include 执行
```

实测白名单：`rar|zip|sql|doc|pdf|jpg|jxl|png|gif|mp3|mp4|jpeg|bmp|swf|flv|ico`；上传落点 `upload/file/`，`path` 用 `../upload/file/<name>` 形式。

## 变体与关联

- 同类「模板编译后 include」链路：极致CMS 留言模板路径含上传图片（`@../../` 截断）、ThinkCMF/ThinkPHP 的 View fetch/display 路径注入、DedeCMS 后台模板编译——差别在路由/参数来源与绕过校验方式，sink 都是「编译缓存 + include」。
- 变体：若编译目录不可写，可尝试让 `path` 指向可上传目录中的文件并以伪协议/包装器读取；若 `doviewHtml` 被限制，可枚举同目录其他类的方法作为入口。
- 上传白名单要结合「内容不重写」与 `include`/模板编译才能执行；单独白名单上传不构成 RCE。

## 检测与防御

- 修复：及时升级官方补丁；禁止由请求参数决定 `PATH_OWN_FILE`/类加载路径，模块加载改为固定白名单映射。
- 上传：白名单 + 内容重写/重编码（图片二次渲染），上传目录禁止执行并移出 web 根或加 Nginx 无解析规则。
- 模板：模板路径禁止外部可控，编译缓存目录不在可写 web 目录；模板引擎对路径做规范化与白名单校验。
- 检测：`admin/index.php` 请求中 `m/c/a` 异常组合、`path` 指向上传目录、短时间「上传→模板编译→访问」序列；编译缓存目录出现新文件；`include` 后出现异常 PHP 执行（webshell 访问日志、不可达页面返回代码输出）。
