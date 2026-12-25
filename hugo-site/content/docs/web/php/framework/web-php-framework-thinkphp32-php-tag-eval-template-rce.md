---
id: web-php-framework-thinkphp32-php-tag-eval-template-rce
title: ThinkPHP 3 模板 <php> 标签内 eval 用户变量：模板文件写法不当导致代码执行
type: scenario
domain: web
path: web/php/framework
technique: thinkphp3-php-tag-eval-rce
tags:
- php
- thinkphp
- thinkphp3
- template
- eval
- rce
- code-audit
cve: []
severity: critical
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V930
  verified_at: '2026-11-17T22:14:27+08:00'
  notes: 已对照原文与图40核对：模板 <php>eval(${name})</php> + assign name + ?name=phpinfo(); 执行 phpinfo 与原文一致；与 assign 数组 _content 覆盖 eval 卡（TMPL_ENGINE_TYPE=php）为不同路径，dedup 判 related 非同链；未复跑
url: /docs/web/php/framework/web-php-framework-thinkphp32-php-tag-eval-template-rce/
draft: false
kb_aliases:
- ThinkPHP php 标签注入
- <php>eval 模板注入
- TP3 模板标签代码执行
- ${name} eval
- 模板源码审计 php 标签
---

## 一句话结论

ThinkPHP 3 的模板引擎支持 `<php>...</php>` 标签，标签内的内容会被当作原生 PHP 代码编译进模板缓存；若模板文件里写了 `<php>eval(${name})</php>` 这类把模板变量拼进 eval 的语句，而控制器又把请求参数 assign 成同名变量，攻击者传 `name=phpinfo();` 即可在服务端执行任意 PHP 代码。这是审计模板文件时需要定位的代码执行 sink。

## 原理

- `<php>` 是 ThinkPHP 模板引擎的原生 PHP 标签：模板编译时标签体被原样输出为 PHP 代码，最终写入 runtime 编译缓存并由 `include` 执行，相当于开发者把任意 PHP 写进模板。
- 业务若在标签内使用 `eval(${name})` 并把 `name` 作为模板变量赋值（`$this->assign('name', I('name'))`），模板编译后 eval 的参数即来自请求；`?name=phpinfo();` 时执行 phpinfo()，也可换成 `system($_GET[1])` 等。
- 该场景不是 ThinkPHP 自身漏洞，而是“模板中写了可执行标签 + 用户输入参与代码字符串”的写法问题；在默认 think 模板引擎下即可触发，不需要修改 `TMPL_ENGINE_TYPE`。
- 与 assign 数组覆盖 `_content` 的 eval 路径不同：那条是 `View::fetch` 对“模板内容”整体 eval（`TMPL_ENGINE_TYPE=php`），本条是模板文件自身包含 `<php>` 标签。

## 触发条件

- ThinkPHP 3.x（原文复现 3.2.3）模板文件内存在 `<php>` 标签，且标签内 eval/assert/包含等语句拼接了用户可控的模板变量。
- 控制器把请求参数 assign 给该变量，模板可被正常渲染。

## 利用步骤

1. 审计模板目录（`Application/*/View/*/*.html`）搜索 `<php>`，再查标签内是否出现 `eval(`、`assert(`、`include`、`system` 等，并回溯模板变量来源。
2. 确认对应控制器 assign 参数来自 `I()`/`$_GET`。
3. 请求对应页面并传入 PHP 语句，例如 `?name=phpinfo();`，页面返回 phpinfo 即代码执行成功；换成写 webshell/执行命令语句。

## PoC

```html
<!-- Application/Home/View/Index/index.html -->
<html><body>
<php>eval(${name})</php>
</body></html>
```

```php
// IndexController.class.php
public function index(){
    $name = I('name');
    $this->assign('name',$name);
    $this->display();
}
```

```text
http://target/index.php/Home/Index/index?name=phpinfo();
```

## 变体与关联

- 同版本 `TMPL_ENGINE_TYPE=php` 下 assign 数组覆盖 `_content` 的模板内容 eval：[[web-php-framework-thinkphp32-show-fetch-content-eval-rce]]。
- View::display 把用户输入拼进模板源字符串的模板注入：[[web-php-framework-thinkphp-view-display-template-source-injection]]。
- 模板缓存文件可写/可包含的延伸利用：[[web-php-framework-thinkphp32-cache-option-template-cache-include-rce]]。
- 边界：模板中无 `<php>` 标签、变量经过白名单/类型约束、或模板编译目录不可写导致模板无法渲染时失效。

## 检测与防御

- 代码审计：全局搜索模板文件中的 `<php>` 标签，禁止在模板内写 eval/assert/文件包含等语句；模板变量只做输出转义。
- 检测：访问参数中出现 `phpinfo()`、`system(`、`eval(` 等 PHP 语句片段并伴随模板页面响应；runtime 模板缓存文件内容出现请求参数。
- 防御：移除模板中的 `<php>` 标签与 eval 写法，用户输入只作为数据渲染；限制 runtime 目录写权限与 Web 可访问性。
