---
id: web-php-deserialization-pop-clone-isset-invoke-file-read
title: PHP POP 链：__destruct 回显触发 __toString，__call 克隆参数引出 __clone→__isset→__invoke 读文件
type: scenario
domain: web
path: web/php/deserialization
technique: php-pop-destruct-tostring-call-clone-isset-invoke
tags:
- php
- deserialization
- pop-chain
- magic-method
- clone
- isset
- invoke
- file-read
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1089
  verified_at: '2026-12-12T20:54:01+08:00'
  notes: 已对照原文Web_pop源码逐环核对六跳链，并在PHP7.3本地复跑exp：public重声明payload对private/protected原类可正常触发__destruct到__invoke读文件，__clone跳板为库内独有；原文无成功截图故保留confidence medium
url: /docs/web/php/deserialization/web-php-deserialization-pop-clone-isset-invoke-file-read/
draft: false
kb_aliases:
- __clone 跳板 POP 链
- clone 触发 __clone
- __call 里 clone 参数
- isset 未定义属性触发 __isset
- 对象属性当函数调用触发 __invoke
- file_get_contents 反序列化链
---

## 一句话结论

当反序列化入口涉及的类里同时存在“析构回显对象、`__toString` 调用未定义方法、`__call` 克隆方法参数、`__clone` 对属性做 `isset`、`__isset` 把属性当函数调用、`__invoke` 读取文件”这六个魔术方法时，可从 sink 逆推构造对象图，用一段 `serialize()` 让反序列化在对象析构时自动走完整条链，最终执行 `file_get_contents('/flag')` 一类的敏感操作。

## 原理

- **魔术方法由语言动作触发，不由调用者显式指定**：`echo`/字符串上下文 → `__toString`；调用未定义或不可见方法 → `__call`（方法名与参数原样传入）；`clone` 对象 → `__clone`；对未定义/不可见属性做 `isset()` → `__isset`；把对象当函数调用 → `__invoke`；对象析构 → `__destruct`。链上每一步的“动作”正好触发下一步的魔术方法，就能把 POP 链任意延长。
- **本题六跳逐环**：
  1. `Start::__destruct` 执行 `echo "...".$this->name`，`name` 是 `Sec` 对象 → `Sec::__toString`；
  2. `Sec::__toString` 调用 `$this->obj->check($this->var)`，`check` 在 `Easy` 上不存在 → `Easy::__call('check', [$var])`；
  3. `Easy::__call` 执行 `$this->cla = clone $var[0]`，参数 `$var[0]` 是 `eeee` 对象 → `eeee::__clone`；
  4. `eeee::__clone` 执行 `isset($this->obj->cmd)`，`cmd` 在 `Start` 上未定义 → `Start::__isset`；
  5. `Start::__isset` 执行 `($this->func)()`，`func` 是 `Sec` 对象，被当函数调用 → `Sec::__invoke`；
  6. `Sec::__invoke` 执行 `file_get_contents('/flag')`，链到 sink。
- **构造要点**：`Sec::$var` 必须是 `eeee` 对象（成为 `__call` 的 `$var[0]`）；`eeee::$obj` 必须是 `Start`（承接 `__isset`）；该 `Start::$func` 必须是 `Sec`（承接 `__invoke`）；`Start::$name` 必须是 `Sec`，其 `$obj` 是 `Easy`。原类中 `private`/`protected` 属性的可见性只影响“外部访问是否触发魔术方法”，序列化注入时按属性名照写即可（PHP 原生序列化中 private 属性名带 `\0类名\0` 前缀，但本题 exp 在 payload 脚本里把属性都声明为 public，反序列化按属性名匹配，链照样成立）。
- **为什么能逆推**：从 sink 反向问“谁会把这个对象当函数调用”，找到 `__isset`；再问“谁会对未定义属性做 `isset`”，找到 `__clone`；再问“谁 `clone` 了攻击者可控的对象”，找到 `__call` 的参数；一路接到入口 `__destruct`/`__wakeup`。
- **边界**：`__destruct` 必须在请求内触发（对象在脚本结束前销毁）；`clone` 的参数必须真是对象（否则致命错误）；调用方法名必须在目标类上确实不存在，否则不会进 `__call`；类不可自动加载时链断。

## 触发条件

- 存在 `unserialize()` 用户输入入口，且相关类可被自动加载/已定义。
- 六个魔术方法齐全：`__destruct`、`__toString`、`__call`、`__clone`、`__isset`、`__invoke`。
- 链上对象属性可被序列化数据控制（public，或按 private/protected 命名规则注入）。
- 目标 PHP 版本对魔术方法语义一致（PHP 5/7/8 均可）。
- sink（本例 `file_get_contents`）未被 `open_basedir` 等限制阻断。

## 利用步骤

1. 通读源码，列出所有魔术方法、内部动作与 sink，标注每条边是“echo / 调未定义方法 / clone / isset / 函数调用 / 赋值”中的哪一种。
2. 从 sink 逆推对象图：`__invoke` ← `Start::__isset` 的 `($this->func)()`；`__isset` ← `eeee::__clone` 的 `isset($this->obj->cmd)`；`__clone` ← `Easy::__call` 的 `clone $var[0]`；`__call` ← `Sec::__toString` 的 `$this->obj->check(...)`；`__toString` ← `Start::__destruct` 的 echo；`__destruct` 由 `unserialize` 后对象销毁自动触发。
3. 本地按对象图 `new` 各对象并赋值，`serialize()` 最外层对象，提交到 `unserialize($_POST['pop'])` 一类入口。
4. 观察 sink 回显（本例 flag）；若文件读取被限制，换用链尾其他原语或读其他路径。

## PoC

```php
<?php
class Start { public $name; public $func; }
class Sec   { public $obj;  public $var;  }
class Easy  { public $cla; }
class eeee  { public $obj; }

$a = new Start; $b = new Sec; $c = new Easy;
$d = new eeee;  $e = new Sec; $f = new Start;
$a->name = $b;   // __destruct echo → Sec::__toString
$b->obj  = $c;   // __toString 调未定义方法 → Easy::__call
$b->var  = $d;   // 作为 __call 参数 → clone → eeee::__clone
$d->obj  = $f;   // isset($obj->cmd) → Start::__isset
$f->func = $e;   // ($func)() → Sec::__invoke → file_get_contents('/flag')
echo serialize($a);
// POST pop=<上面输出>
```

## 变体与关联

- **另一条六跳链**：`__destruct→__set→__toString→__get→__isset→__call→__invoke eval`，见 [[web-php-deserialization-destruct-set-tostring-get-isset-call-invoke-eval]]；本卡独有 `__clone` 跳板与“`__call` 参数克隆”接法。
- **相近魔术方法链**：[[web-php-deserialization-destruct-tostring-set-invoke-pop-system]]、[[web-php-deserialization-gambler-wakeup-tostring-get-invoke-file-read]]。
- **变体**：`__clone` 也常由反序列化后代码主动 `clone`（如框架克隆原型对象）触发；`empty()`/`isset()` 均可触发 `__isset`；`__invoke` 也可由 `array_map`/`call_user_func` 等把对象当 callable 的 API 触发。
- **边界**：`clone` 非对象会致命错误；`__call` 的参数由调用方传入，必须让调用方对象的属性指向攻击者要传递的对象。

## 检测与防御

- **消除入口**：不要对用户输入 `unserialize`；必须使用时加 `allowed_classes` 白名单，或改用 JSON 等无对象的数据格式。
- **收敛魔术方法**：`__destruct`/`__wakeup` 中不要调用外部对象方法；避免在魔术方法里执行 `clone`、把属性当函数调用、`eval`/`include`/文件读写等危险动作。
- **静态检测**：以 `__destruct`/`__wakeup` 为起点做“魔术方法边”可达性分析，找出通往危险 sink 的链（PHPGGC 思路、progpilot/rips 类工具）。
- **运行时**：`open_basedir`、`disable_functions` 限制文件读；WAF 拦截形如 `O:<数字>:"` 的序列化串（注意 base64/压缩包装）。
