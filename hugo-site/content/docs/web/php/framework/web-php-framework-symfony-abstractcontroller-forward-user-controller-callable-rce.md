---
id: web-php-framework-symfony-abstractcontroller-forward-user-controller-callable-rce
title: Symfony 3.4 AbstractController::forward() 用户可控控制器名 RCE：控制器可为任意 PHP callable，forward(shell_exec, ["cmd"=>"id"]) 即执行任意 PHP 函数（Symfony Framework 3.4.*）
type: scenario
domain: web
path: web/php/framework
technique: symfony-abstractcontroller-forward-user-controlled-callable-rce
tags:
- php
- symfony
- framework
- rce
- forward
- callable
- controller
- vulnerability-analysis
cve: []
affected_versions: Symfony Framework 3.4.* (Linux)
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1402
  verified_at: '2026-12-20T02:40:29+08:00'
  notes: 已对照原文与截图核对：forward() 语义、控制器可为任意 PHP callable（system/shell_exec）、两种参数注入写法（compact('cmd') 与 array_merge(, query->all())）、PoC 路由/控制器源码与请求 URL、截图 LogicException 回显 /etc/passwd、厂商 disputed 立场均一致；affected_versions 取自原文「受影响的系统：Linux 上运行的 Symfony Framework 3.4.*」。
url: /docs/web/php/framework/web-php-framework-symfony-abstractcontroller-forward-user-controller-callable-rce/
draft: false
kb_aliases:
- Symfony forward() RCE
- Symfony 3.4 forward 远程代码执行
- AbstractController forward callable
- Symfony forward shell_exec
- Symfony 控制器名 用户可控
- forward 任意函数调用
- Symfony 路由参数 传入 forward
---

## 一句话结论

Symfony 3.4 的 `AbstractController::forward()` 把第一个参数当“控制器名”解析，而 Symfony 允许控制器是任意 PHP callable（函数名、类方法等）；当应用把用户可控数据传进 `forward($controller, $path, ...)` 的控制器名或路径数组时，攻击者能让它解析并调用任意 PHP 内置函数（如 `system`/`shell_exec`），路径数组中与函数形参同名的键值成为实参——GET `/forward/shell_exec/id` 或 `/forward2/shell_exec?cmd=id` 即执行 `shell_exec('id')`，Linux 上任意命令执行。受影响为 Linux 上的 Symfony Framework 3.4.*。

## 原理

- **forward() 的语义**：`AbstractController::forward()` 用于把当前请求转发给另一个控制器；它按控制器名解析 callable 并“实例化”，再尝试从提供的参数和当前请求中解析调用新控制器所需的实参。参数解析期间会在传递给 `forward()` 的路径数组（第二参数）中按形参名搜索匹配项。
- **控制器可以是任意 PHP callable**：Symfony 文档允许控制器是任何可被 PHP 调用的 callable（“a simple controller”）。因此字符串 `'system'` 也会被视作有效控制器——因为它可以被有效调用——并解析为 PHP 内置的 `system()` 函数；Symfony 能成功解析并构造该控制器，然后尝试从提供的参数与请求中解析调用所需的参数（按名称匹配）。通常参数对不上会导致控制器解析失败，但只要攻击者掌控路径数组（及/或请求参数）中与目标函数形参同名的键值，就能成功调用。
- **触发条件（代码层）**：应用把不受信任的用户数据传给 `forward()` 的第一个参数（控制器名/可调用），并且攻击者至少能控制第二个参数（路径数组）的一部分（通常来自命名的 URL 路由参数或查询参数）。开发者把参数引入路径数组的常见写法有两种：路由参数放进 `$path = compact('cmd')` 后 `return $this->forward($controller, $path, $query);`，或 `$path = array_merge($path, $req->query->all()); return $this->forward($controller, $path, $query);`。
- **为什么能 RCE**：`forward()` 解析的 callable 没有白名单/类型限制，任何 PHP 函数都是合法 callable——原本“转发到某控制器类方法”的机制被诱导去调用 PHP 内置函数 `shell_exec`/`system` 等，参数即路径数组中与函数形参同名的值。原文用 `shell_exec` + 键 `cmd` 演示：`$path = ['cmd' => 'id']` 被按形参名匹配给 `shell_exec`，执行 `id`（原文示例中路径数组键名 `cmd` 与 PHP 7 时代 `shell_exec` 的内部 arginfo 形参名一致；不同 PHP 版本内置函数形参名可能变化，应按目标环境反射确认）。
- **实测（原文截图）**：按 PoC 路由 `/forward/{controller}` + `myForward2` 把 query 合并进 path，请求 `http://localhost:8000/forward2/shell_exec?cmd=cat%20/etc/passwd`，返回 Symfony 红色异常页——`LogicException: The controller must return a response (root:x:0:0:root:/root:/bin/bash daemon:x:1:1:daemon:...` 与 `HTTP 500 Internal Server Error`。异常消息里带出 `/etc/passwd` 全部内容，证明 `shell_exec` 已执行、命令输出作为“控制器返回值”被 Symfony 拼进 LogicException（因控制器未返回 Response 对象而报 500）。
- **厂商立场与边界**：Symfony 供应商回应认为 `forward()` 方法本身没有安全漏洞——把 callable 作为参数的公共方法（类比 PHP 的 `array_filter`）在传入不可信用户输入时才会出问题，应由开发者自行校验输入；这是一个 disputed advisory，并非默认配置即 exploitable，**只有应用确实把用户输入传给 `forward()` 的控制器名/路径数组时才可利用**。原文也指出文档中未提及 `forward()` 的 security implication。
- **环境说明**：受影响系统在原文标记为 Linux 上的 Symfony Framework 3.4.*（PoC 命令为 Linux shell 命令；框架漏洞本身与 OS 无关，Linux 只是原文测试环境）。

## 触发条件

- 目标运行 Symfony Framework 3.4.*（漏洞位于 `AbstractController` 提供的 `forward()`）；
- 应用代码把用户可控数据作为控制器名（第一参数）传给 `AbstractController::forward()`，且攻击者可至少控制第二参数（路径数组）中与目标 PHP 函数形参同名的键，或应用把查询参数合并进路径数组；
- 典型存在可点的路由：路径参数（如 `{controller}`、`{cmd}`）或 query 参数被直接透传给 `forward()` 的控制器；
- 攻击目标 PHP 函数为任意可调用函数（如 `shell_exec`/`system`），其形参名与攻击者可控键名一致。

## 利用步骤

1. 在目标应用中找到把路由参数/查询参数传给 `forward($controller, $path, $query)` 的控制器（原文示例路由 `path: /forward/{controller}/{cmd}` 与 `path: /forward/{controller}` 两种）。
2. 选择要调用的 PHP 函数与实参键名：原文用 `shell_exec`，路径数组键 `cmd` 对应其形参（`['cmd' => 'id']`）。
3. 发送请求：路由参数写法 `GET /forward/shell_exec/id`（控制器里 `$path = compact('cmd')` 放入 `cmd`）；或查询参数写法 `GET /forward2/shell_exec?cmd=id`（控制器里 `array_merge($path, $req->query->all())`）。
4. 观察结果：Symfony 把控制器解析为 `shell_exec` 并以 `'id'` 调用；原文验证请求 `http://localhost:8000/forward2/shell_exec?cmd=cat%20/etc/passwd` → 异常页 `LogicException: The controller must return a response (root:x:0:0:... )`，/etc/passwd 内容回显在异常消息内（HTTP 500）。
5. 进一步：输出不回显时可换用可产生副作用的函数（写 webshell 文件、反弹 shell 等）；若目标函数形参名不同，按目标 PHP 版本的反射参数名调整键名。

## PoC

路由与控制器（原文）：

```yaml
forward:
  path: /forward/{controller}/{cmd}
  defaults: { _controller: 'App\Controller\BaseController::myForward1' }
```

```php
public function myForward1($controller, $cmd, array $path = array(), array $query = array()) {
    // Add the cmd var to the path array
    if ($cmd) {
        $path = compact('cmd');
    }
    return $this->forward($controller, $path, $query);
}
```

请求：`http://127.0.0.1/forward/shell_exec/id`

变体（查询参数合并进路径数组，原文）：

```yaml
forward2:
  path: /forward/{controller}
  defaults: { _controller: 'App\Controller\BaseController::myForward2' }
```

```php
public function myForward2($controller, array $path = array(), array $query = array()) {
    $req = App::getRequest();
    $path = array_merge($path, $req->query->all());
    return $this->forward($controller, $path, $query);
}
```

请求：`http://127.0.0.1/forward2/shell_exec?cmd=id`，及原文最终的
`http://localhost:8000/forward2/shell_exec?cmd=cat%20/etc/passwd`

（原文另给出标准 Symfony `public/index.php` 前端控制器代码，未做改动；实测截图见上述 LogicException 中的 /etc/passwd 内容。）

## 变体与关联

- **变体**：`system` 等其他 PHP 函数同样可被解析为控制器（原文以 `system` 为例说明“string 'system' 也是合法的控制器”）；路由参数直传与 query 数组合并两种参数注入路径；参数名按目标函数形参名匹配。
- **同类机制**：PHP 框架把“字符串 → callable/函数名”直接解析执行导致任意函数调用的模式（如 ThinkPHP 的 `call_user_func`/`invokeFunction` 系列），见 [[web-php-framework-thinkphp-5x-call-user-func-filter-post-rce]]、[[web-php-framework-thinkphp-5x-invokefunction-captcha-rce]]。
- **同组件关联**：[[web-php-framework-symfony-debug-profiler-open-arbitrary-file-read]]（同 Symfony 框架的另一类漏洞：debug profiler 任意文件读取；与本卡不同 sink，无关联链）。
- **边界**：vendor 不认可为漏洞（disputed）；仅当应用把用户输入交给 `forward()` 的控制器名/路径数组时成立。Symfony 后续版本中 `AbstractController::forward()` 的签名与参数解析行为变化需按版本核对。

## 检测与防御

- **检测**：审计 Symfony 控制器中对 `$this->forward(...)` 的调用，追踪第一参数是否来自请求（路由参数/query/body），以及 `$path` 是否被 `compact`/`array_merge($path, $request->query->all())`/`$request->attributes` 等填充了用户可控键；代码搜索 `->forward(` 与 `$request->query->all()`、`compact(` 的组合。
- **防御**：不要把用户输入作为 `forward()` 的控制器名——控制器名必须为代码内硬编码常量或服务端白名单映射（如 `'app_' . $route` 到固定类方法）；若必须动态转发，用白名单枚举允许的控制器，不要将请求 query/参数合并进路径数组；参数只按预期键显式取值并校验类型。
- **修复/响应**：Symfony 官方认为这是使用方式问题未发 CVE；升级到 Symfony 支持版本并不能自动消除该用法，需要按上述方式改代码。
