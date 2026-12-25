---
id: web-php-deserialization-laravel57-validgenerator-pendingcommand-run-trigger
title: Laravel 5.7 ValidGenerator 借 validator=[PendingCommand,run] 触发 PendingCommand::run，复用容器 call 链执行 system
type: scenario
domain: web
path: web/php/deserialization
technique: laravel57-validgenerator-validator-pendingcommand-run
tags:
- php
- laravel
- deserialization
- pop-chain
- faker
- symfony
- pendingcommand
- call-user-func
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-21'
updated: '2026-11-22'
affected_versions: Laravel 5.7（原文环境）
verification:
  verified_by: verifier-V1000
  verified_at: '2026-11-22T00:27:58+08:00'
  notes: 已对照原文与截图(15/16)核对 exp 对象图：ImportConfigurator{parent=ValidGenerator{generator=RouteCollection, validator=[PendingCommand,run]}}。依原文调用栈（PendingCommand->__destruct 位于 ValidGenerator->__call 与 run 之间）及 PHP 7.3 语义修正了原理：RouteCollection::addCollection 的 self 类型约束收到数组会抛 TypeError，while 中的 call_user_func(validator) 实际到不了，run() 由对象图销毁时的 PendingCommand::__destruct 触发（Laravel 5.7 PendingCommand::__destruct 未执行时调 run）；run 之后容器 call 链与原 CVE-2019-9081 卡一致。与 8.32 ValidGenerator 链、直接 PendingCommand 入口链均不同。未复跑 PoC。
url: /docs/web/php/deserialization/web-php-deserialization-laravel57-validgenerator-pendingcommand-run-trigger/
draft: false
kb_aliases:
- Laravel 5.7 故技重施
- ValidGenerator validator
- PendingCommand run 触发
- call_user_func([PendingCommand,run])
- ImportConfigurator 再入
---

## 一句话结论

当直接使用 `PendingCommand::__destruct` 的入口被拦截时，可改让 `Faker\ValidGenerator` 的 `validator` 属性等于 `[PendingCommand 实例, 'run']`：`ImportConfigurator::__destruct → parent->addCollection(...)` 触发 `ValidGenerator::__call`；其 do-while 第一步 `call_user_func_array([$this->generator, 'addCollection'], [...])` 会因 `RouteCollection::addCollection()` 的 `self` 类型约束收到数组而抛 TypeError，对象图销毁/异常清理时 validator 里的 `PendingCommand::__destruct` 被调用并执行 `run()`（原文调用栈截图同样显示 PendingCommand->__destruct 位于 ValidGenerator->__call 与 run 之间），后者继续走 `$this->app[Kernel::class]->call($this->command,$this->parameters)` 的容器调用链，最终 `call_user_func_array('system',['whoami'])` 执行命令。

## 原理

- **触发壳**：`Symfony ImportConfigurator::__destruct()` 执行 `$this->parent->addCollection($this->route)`；`parent` 设为 `Faker\ValidGenerator`（无 `addCollection` 方法）触发其 `__call`。
- **ValidGenerator 的 do-while 与实际触发点**：`Faker\ValidGenerator::__call($name,$arguments)` 是 do-while——先 `$res = call_user_func_array([$this->generator, $name], $arguments)`，再在 while 条件里 `call_user_func($this->validator, $res)`。原文对象图把 `generator` 设为 `RouteCollection`、`route` 设为数组，`RouteCollection::addCollection()` 的 `self` 类型约束会因收到数组抛 TypeError，while 条件里的 validator 调用实际到不了；真正执行 `run()` 的是对象图销毁/异常清理时 validator 数组里的 `PendingCommand::__destruct`（Laravel 5.7 中 PendingCommand::__destruct 在未执行时调用 run()，原文调用栈截图也显示 PendingCommand->__destruct 在 run 之前）。该链仍成立，但触发依赖 PendingCommand 自身析构而非 ValidGenerator 主动回调 validator。
- **PendingCommand::run**：与 CVE-2019-9081 同一条已入库的容器调用链——`run()` 中 `$this->app[Kernel::class]->call($this->command, $this->parameters)`；`app` 设为 `Illuminate\Foundation\Application` 并通过 `bindings['Illuminate\Contracts\Console\Kernel']['concrete']` 解析得到容器对象，`Container::call → BoundMethod::call → call_user_func_array('system', $parameters)` 执行命令。
- **为什么需要这一变体**：部分环境/过滤会拦截直接以 `PendingCommand` 为顶层对象的序列化串，把它藏进 `ValidGenerator.validator` 后，顶层对象变成 `ImportConfigurator`，绕开以类名/入口为依据的检测。
- 原文另有一条用 `Illuminate\Validation\Rules\RequiredIf`（`condition=[PendingCommand,'run']`）+ Symfony `Cookie`/`CollectionConfigurator` 的同类触发变体，目标同样是让 `PendingCommand::run` 被 `call_user_func` 调用；其精确调用顺序在原文图片中，本卡不展开。

## 触发条件

- 目标为 Laravel 5.7，存在可控 `unserialize()` 入口；vendor 含 symfony/routing、faker、laravel/framework 的 PendingCommand/Application。
- 应用允许加载 `Faker\ValidGenerator`（faker 包在 vendor 中）。
- 仅用于授权测试/CTF。

## 利用步骤

1. 构造 `PendingCommand`：`command='system'`、`parameters=['whoami']`、`test` 用可返回数组的 fake 对象、`app=Application`（bindings 设 `Illuminate\Contracts\Console\Kernel => ['concrete'=>'Illuminate\Foundation\Application']`）。
2. 构造 `ValidGenerator{generator:RouteCollection{}, validator:[PendingCommand,'run'], maxRetries:1}`。
3. 构造 `ImportConfigurator{route:['x'], parent:ValidGenerator}`，序列化并 URL 编码投递。
4. 析构触发 `addCollection` → `ValidGenerator::__call` → `RouteCollection::addCollection` 收到数组抛 TypeError → 对象图销毁时 `PendingCommand::__destruct` → `run()` → 容器 call → system 执行。

## PoC

```php
<?php
// 关键对象图（详细类定义见原文 exp）
$pc = new PendingCommand();          // command=system, parameters=['whoami'], app=Application(bindings...)
$vg = new Faker\ValidGenerator();
$vg->generator = new Symfony\Component\Routing\RouteCollection();
$vg->validator = [$pc, 'run'];
$ic = new Symfony\Component\Routing\Loader\Configurator\ImportConfigurator();
$ic->route = ['x'];
$ic->parent = $vg;
echo urlencode(serialize($ic));
```

## 变体与关联

- 直接入口：`PendingCommand::__destruct → run` 的完整链见 [[web-php-deserialization-laravel57-pendingcommand-application-boundmethod-system-rce]]（CVE-2019-9081）。
- 同类间接触发：`RequiredIf.condition=[PendingCommand,'run']` + Cookie/CollectionConfigurator（原文链 5，细节在图片）。
- Laravel 8.32 的 ImportConfigurator → ValidGenerator 链收尾不同（DefaultGenerator + call_user_func），见既有 8.32 卡。

## 检测与防御

- 检测：序列化数据中出现 `ValidGenerator`、`validator` 指向 `[PendingCommand,'run']`、`ImportConfigurator` 等组合；其他 PendingCommand 载体同样监控。
- 防御：禁止不可信 unserialize、`allowed_classes` 白名单、升级 Laravel/移除不必要 vendor、拦截已知 gadget 类名。
