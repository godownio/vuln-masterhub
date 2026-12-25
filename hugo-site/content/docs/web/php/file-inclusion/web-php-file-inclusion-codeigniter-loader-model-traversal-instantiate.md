---
id: web-php-file-inclusion-codeigniter-loader-model-traversal-instantiate
title: CodeIgniter Loader::model() 用户可控模型名目录穿越：../ 拼入 require_once 路径，加载即 new 实例化执行攻击者类构造函数
type: scenario
domain: web
path: web/php/file-inclusion
technique: ci-loader-model-path-traversal-instantiate
tags:
- php
- codeigniter
- file-inclusion
- path-traversal
- require-once
- rce
- code-audit
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V931
  verified_at: '2026-11-17T22:16:20+08:00'
  notes: 已对照原文核对：Loader::model 切分/require_once/new 连续执行、class/method 来自请求、X-Requested-With 条件、../ 穿越到 /tmp 均与原文一致；补充修正 strtolower 后 require 文件名为全小写的细节。未复跑，文章无执行回显，confidence medium 保留。
url: /docs/web/php/file-inclusion/web-php-file-inclusion-codeigniter-loader-model-traversal-instantiate/
draft: false
kb_aliases:
- CodeIgniter 模型加载文件包含
- load->model 目录穿越
- CI Loader::model LFI
- 动态模型名任意文件包含
---

## 一句话结论

CodeIgniter 控制器若把用户输入直接传给 `$this->load->model($class)`，Loader::model 会把 `../` 原样保留在 `models/` 前缀之后拼成 `require_once` 路径，命中后立即 `new $model()` 实例化；攻击者只要有一个任意文件写入点（上传到 /tmp、日志投毒等）放下一个 `.php` 类文件，就能让该文件被包含并在加载瞬间执行构造函数，形成任意代码执行。

## 原理

- CodeIgniter 的 `Loader::model($model)` 处理用户可控模型名时只做了路径拆分，没有做穿越过滤：
  - 以最后一个 `/` 切分，`$path` 取前半段（保留 `../`），`$model` 取末段；
  - 用 `$mod_path.'models/'.$path.$model.'.php'`（`$model` 已 `strtolower`）做 `file_exists` 探测，命中即 `require_once`；
  - 随后执行 `$CI->$name = new $model();`（`$name` 取末段原大小写，用于设置属性名；`$model` 被 `strtolower`，PHP 类名大小写不敏感，仍能实例化）。
- 关键点在于 **包含与实例化在同一函数内连续完成**：`require_once` 执行攻击者文件里的类定义后，紧接着的 `new` 会立刻调用该类的 `__construct()`，因此攻击者不需要控制后续流程即可执行代码。
- 文章场景中控制器逻辑为：从 POST（无 POST 时取 GET）读取 `class` 与 `method`，`isMethodAllowed($method)` 只校验方法名白名单（不校验 `class`），然后 `$this->load->model($class)`，再尝试 `$this->$class->$method($data)`。请求须带 `X-Requested-With: XMLHttpRequest`（`is_ajax_request` 判断）。
- 结合任意文件写入：文章上传的文件被落到 `/tmp/<原名>`，模型参数填 `../../../../…/tmp/TempClass`，Loader 经 `strtolower` 后拼出的路径穿越到 `/tmp/tempclass.php`（Linux 大小写敏感时落盘文件名需为末段全小写），包含并在 `new tempclass()` 时执行 `TempClass::__construct()`。
- 控制器的 `$this->$class->$method($data)` 使用的属性名是完整穿越串，通常无法命中 Loader 以末段注册的属性；文章 PoC 的实际执行点均在构造函数，因此不影响利用。

## 触发条件

- CodeIgniter 应用存在动态模型加载入口：`load->model()` 的实参来自请求参数（常见于接口分发、排序/组件选择等业务）。
- 攻击者能将一个 `.php` 文件写到可被路径穿越命中的可读位置（上传落盘、任意文件写、日志投毒等）；文件名需以 `.php` 结尾，因为框架自动追加 `.php` 后缀。
- 文件内定义的类名与末段文件名一致，构造函数即执行点；Loader 会在拼路径前 `strtolower($model)`，require 的文件名需为末段全小写（如 `tempclass.php`），类名本身大小写不敏感。
- 请求头 `X-Requested-With: XMLHttpRequest`（若入口有异步判断）；方法名需落在白名单内。

## 利用步骤

1. 准备 payload 文件 `TempClass.php`：类 `TempClass` 的 `__construct()` 写入二次文件（如 `/tmp/TempClass2.php` 壳类）或直接执行动作。
2. 通过上传点把 payload 落到 `/tmp/TempClass.php`（原名保留即可预测路径）。
3. 向动态分发接口发送 `class=../../../../../../tmp/TempClass`、`method=<白名单方法>` 的请求。
4. `Loader::model` 拼接后 `file_exists` 命中，`require_once` 包含并 `new` 实例化，构造函数执行。
5. 之后可再次包含攻击者控制的稳定文件（二次写入的壳类），配合 `$method`/参数实现命令执行。

## PoC

最小包含请求（multipart，按实际参数名调整）：

```
POST /Meathods/method1 HTTP/1.1
X-Requested-With: XMLHttpRequest
Content-Type: multipart/form-data; boundary=----x

------x
Content-Disposition: form-data; name="class"

../../../../../../../../tmp/TempClass
------x
Content-Disposition: form-data; name="method"

getData1
------x--
```

payload 文件（类名与文件名一致，构造函数执行）：

```php
<?php
class TempClass {
    function __construct() {
        // 写二次文件或直接执行，例如把 base64 解码后的壳类写到 /tmp/TempClass2.php
        file_put_contents('/tmp/TempClass2.php', base64_decode('...'));
    }
    function getData1($params) { }
}
```

> Linux 大小写敏感环境下，落盘文件名需为全小写 `tempclass.php`（Loader 先 `strtolower($model)` 再拼 require 路径）；类名 `TempClass` 大小写不敏感，可正常实例化。

## 变体与关联

- 变体：`$path` 穿越被过滤时，可尝试把文件写到 `models/` 相对路径可覆盖的位置；`require_once` 只允许一次，同一文件多次包含不会重复执行，需用不同文件名或二次落盘绕过。
- 关联：本卡常与“上传即删 + 条件竞争包含”组合成完整 RCE 链（见同批次 `/tmp` 瞬时文件竞态卡）；与其他 PHP 文件包含卡的差异在于 sink 是框架 Loader 的模型加载路径。
- 审计要点：全局搜索 `load->model(` 并回溯实参来源；同类动态类分发（`$this->$class->$method`）也值得一并排查。

## 检测与防御

- 检测：请求参数（class/model/组件名）出现 `../` 或绝对路径；`models/` 目录下出现源自上传/临时目录的包含；`load->model` 实参不可信。
- 防御：模型/方法使用固定映射表白名单；对模型名 `basename()` 后与白名单比对，路径拼接后 `realpath()` 校验必须位于 models 目录；禁止 `..`；不在包含后立即实例化不可信类；上传/临时目录不可被包含（open_basedir 隔离）。
