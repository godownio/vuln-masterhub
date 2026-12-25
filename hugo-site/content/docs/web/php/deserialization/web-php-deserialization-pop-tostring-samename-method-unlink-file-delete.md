---
id: web-php-deserialization-pop-tostring-samename-method-unlink-file-delete
title: PHP POP 链任意文件删除：echo 触发 __toString，$this->obj->Delete() 同名方法被反序列化替换为含 unlink 的类，cache_file 路径穿越删文件
type: scenario
domain: web
path: web/php/deserialization
technique: php-pop-chain-tostring-same-name-method-unlink-arbitrary-file-delete
tags:
- php
- deserialization
- pop-chain
- magic-methods
- tostring
- same-name-method
- unlink
- path-traversal
- file-delete
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V940
  verified_at: '2026-11-18T01:00:01+08:00'
  notes: 已对照原文全文及3张图核对：POP 链（unserialize([data])→echo→Test1::__toString→$this->obj->Delete() 替换为 Test2，cache_file 路径穿越 + file_exists/@unlink）与卡内一致；PoC 与原文 Test1/Test2 代码一致（card 已注明原文路径字符串全角引号属排版笔误）；图1/2 为手册截图、图3 为简单 __wakeup eval 示例（PHP 5.6.9），均支持背景描述。dedup top 候选（gambler file_read、pop-wakeup-tostring-system、PhpOffice phar delete 等）均为不同链；跳过的 Ezpop 题已由现存 __wakeup(preg_match)→__toString→__get→__invoke 卡覆盖，跳过理由成立。未实际执行样本。
url: /docs/web/php/deserialization/web-php-deserialization-pop-tostring-samename-method-unlink-file-delete/
draft: false
kb_aliases:
- POP 链任意文件删除
- 同名方法劫持
- __toString 同名函数替换
- unlink 路径穿越
- 反序列化删除任意文件
- Test1 Test2 Test3 POP 链
---

## 一句话结论

代码在 `echo $user_data` 时对反序列化对象做字符串化，触发 `Test1::__toString()` 里的 `$this->obj->Delete()`；正常流程中 `obj` 是安全的 `Test3` 实例，但攻击者可以在序列化数据里把 `obj` 改成同样实现 `Delete()` 的 `Test2` 实例，`Test2::Delete()` 拼接 `cache_file` 属性后执行 `file_exists`+`unlink`，配合 `../../../../` 路径穿越即可删除服务器上任意存在且 Web 进程有权限的文件。

## 原理

- **入口与触发**：`$user_data = unserialize($_GET['data']); echo $user_data;`。`echo` 一个对象要求字符串，PHP 自动调用该对象的 `__toString()`，因此反序列化即执行魔术方法，不需要业务代码显式调方法。
- **同名方法劫持（多态替换）**：`Test1::__toString()` 返回 `$this->obj->Delete()`。构造器默认把 `obj` 设为 `Test3`（`Delete()` 只返回一句话，无害）；但反序列化不会执行构造器，属性完全来自攻击者的序列化串。把 `obj` 实例化为 `Test2`，同一行 `$this->obj->Delete()` 就改为调用 `Test2::Delete()`——这就是 POP 链的核心：不改代码，只改对象属性指向，把同名方法换成危险实现。
- **sink 与路径穿越**：`Test2::Delete()` 用 `"/var/www/html/cache/tmp/{$this->cache_file}"` 拼路径，`file_exists` 后 `@unlink($file)`。`cache_file` 完全可控，填 `../../../../test.php` 等相对路径即可跳出 cache 目录删除任意文件（如 install.lock、`.htaccess`、备份文件）；路径存在时静默删除，返回值只用于响应提示。
- **为什么能成立**：PHP 反序列化只还原对象图，不校验属性类型与来源；`__construct()` 在 `unserialize` 时不会执行，攻击者可以直接构造出「本该是 Test3 的属性装着 Test2」的非法状态；魔术方法 `__toString` 在 echo/字符串操作时自动触发，把入口与 sink 连起来。`@unlink` 抑制报错，排查时无明显异常。

## 触发条件

- 存在用户可控的 `unserialize()` 入口（本例 GET 参数），且未使用 `allowed_classes` 白名单。
- 反序列化结果被当作字符串使用（`echo`、拼接、`strlen` 等），触发 `__toString`；或其它魔术方法被自动触发。
- 链上有「魔法方法内调用属性对象的方法」，且存在同名方法但实现危险的类（本例 `Delete()` 含 `file_exists`+`unlink`）。
- 危险方法内的文件路径可由属性控制，且目标 PHP 进程对目标文件有删除权限（通常 Web 根下可写文件即可）。

## 利用步骤

1. 审计入口与类定义，确认 `unserialize` 结果会被 `echo`（触发 `__toString`）。
2. 在 `__toString` 中找到 `$this->obj->方法名()` 的调用，记下方法名（本例 `Delete`）。
3. 在其它类中寻找同名但更危险的方法（本例 `Test2::Delete()` 的 `unlink`），确认路径属性可控。
4. 在本地按类结构构造对象：`Test1` 的 `obj` 属性设为 `Test2` 实例，`Test2->cache_file` 设为带 `../` 的目标路径；`serialize` 后 URL 编码（注意 `protected` 属性名带 `\0*\0` 前缀，直接构造对象序列化最稳妥）。
5. 提交 `?data=<序列化串>`，服务端 echo 触发链，文件被删除；如需验证可先删一个自建的无害文件。

## PoC

```php
<?php
class Test1 {
    protected $obj;
    function __construct(){ $this->obj = new Test2; }   // 仅用于本地生成属性结构
}
class Test2 {
    public $cache_file = '../../../../test.php';        // 相对 /var/www/html/cache/tmp/ 穿越
}
$evil = new Test1();
echo urlencode(serialize($evil));
?>
```

```http
GET /index.php?data=<URL 编码后的序列化串> HTTP/1.1
Host: <target>
```

目标服务端执行到 `Test2::Delete()`：`$file = "/var/www/html/cache/tmp/../../../../test.php"`，`file_exists` 为真则 `@unlink` 删除。原文示例源码中路径字符串使用了全角引号，属文章排版笔误，实际代码应为普通双引号。

## 变体与关联

- **方法名变体**：`Delete()` 可换成任意同名方法（`save`、`run`、`log`、`close` 等），只要链上类中存在同名但危险实现；也可直接把 `$this->obj` 指向 PHP 内置类的实例，若某个魔术方法以 `$obj->method()` 形态调用且内置类有对应危险方法。
- **起点变体**：`__toString` 可由 `echo`、字符串拼接、`strlen`/`preg_match` 等触发；`__destruct`/`__wakeup` 可直接作链头，无需 echo。
- **sink 变体**：`unlink` 之外，同名方法里也可以是文件写入、`copy`、`rename`、命令执行等；影响从任意文件删除升级为任意文件写入/RCE。
- **影响扩展**：删除 `install.lock` 可让 CMS 重新安装从而接后台 getshell；删除 `.htaccess` 可解除访问限制；删除日志/告警文件辅助隐蔽。
- 关联：[[web-php-deserialization-destruct-cup-eval-pop]]（同为简单教学 POP 链，链尾 eval）、[[web-php-deserialization-magic-chain-eval-wakeup-bypass]]（通用魔术方法链构造方法论）。
- **边界**：`allowed_classes` 白名单、`unserialize` 前对输入做类型/格式校验、`__toString` 中不调用属性对象的方法、路径做 `realpath`+固定目录校验时链失效；删除操作仍受文件系统权限限制。

## 检测与防御

- **检测**：请求参数出现 `O:`、`s:`、`a:` 等序列化结构且包含 `unlink` 相关属性路径；审计 `__toString`/`__wakeup`/`__destruct` 中对属性对象的同名方法调用；监控 Web 进程执行 `unlink`、删除 Web 根下文件的行为（auditd/fanotify 文件删除事件）。
- **防御**：禁止对用户输入直接 `unserialize`，改用 JSON；必须反序列化时 `unserialize($s, ['allowed_classes' => [...]])` 并校验属性类型/白名单；`__toString` 等魔术方法内不要调用可控对象的方法；文件操作路径使用固定白名单 + `realpath` 前缀校验，禁止 `../`。
- **加固**：Web 根目录文件权限收紧（进程不可写非必要目录）；关键文件（install.lock、.htaccess、配置文件）单独只读保护并做完整性监控。
