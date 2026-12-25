---
id: web-php-deserialization-symfony-unicodestring-normalizer-lazystring-pop
title: Symfony String POP 链：UnicodeString::__wakeup 经 normalizer_is_normalized 强制触发 LazyString::__toString，可调用数组动态调用 RCE
type: scenario
domain: web
path: web/php/deserialization
technique: symfony-unicodestring-wakeup-normalizer-lazystring-pop
tags:
- php
- deserialization
- pop-chain
- symfony
- unicode-string
- lazy-string
- normalizer
- magic-method
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V993
  verified_at: '2026-11-21T18:20:24+08:00'
  notes: 已对照原文与2张调用栈图核对：UnicodeString::__wakeup 执行 normalizer_is_normalized($this->string) 时把 LazyString 对象强制转字符串触发 __toString，($this->value)() 动态调用，img02 栈 UnicodeString.php:350→bootstrap.php:15→Normalizer.php:47→LazyString.php:103→IndexAction->run 与卡内一致；机制正确。核对中修正了可调用数组写法：run() 为非静态且使用 $this，value 须传 IndexAction 对象实例而非类名（已同步修正卡与 staging）。未验证点：原文未给序列化 POC，未实际复现；normalizer 依赖 intl/polyfill。
url: /docs/web/php/deserialization/web-php-deserialization-symfony-unicodestring-normalizer-lazystring-pop/
draft: false
kb_aliases:
- UnicodeString __wakeup 链
- normalizer_is_normalized 触发 __toString
- LazyString __toString 闭包调用
- Symfony String POP 链
- LazyString 可调用数组
---

## 一句话结论

Symfony String 组件的 `UnicodeString::__wakeup()` 会执行 `normalizer_is_normalized($this->string) ?: ...`；该函数要求字符串参数，若把 `$this->string` 设为 `Symfony\Component\String\LazyString` 对象，PHP 会调用其 `__toString()`，而 LazyString 的 `__toString()` 执行 `return $this->value = ($this->value)();`——把 `value` 设为可调用数组（如 `[IndexAction 对象实例, "run"]`）或闭包，即可在反序列化时触发任意方法/函数调用；原文调用栈验证了 `UnicodeString->__wakeup → normalizer_is_normalized → Normalizer::isNormalized → LazyString->__toString → IndexAction->run` 的完整链。

## 原理

- **起点 `UnicodeString::__wakeup`**：
  ```php
  public function __wakeup() {
      normalizer_is_normalized($this->string) ?: $this->string = normalizer_normalize($this->string);
  }
  ```
  反序列化对象时 `__wakeup` 自动执行；`$this->string` 完全可控。
- **强制字符串转换**：`normalizer_is_normalized()`（PHP intl 或 symfony/polyfill-intl-normalizer 提供）要求字符串参数。传入对象时，PHP 会尝试用其 `__toString()` 转为字符串——这是 POP 链里常见的“对象被当作字符串使用”跳板。
- **跳板 `LazyString::__toString`**：
  ```php
  public function __toString() {
      if (\is_string($this->value)) { return $this->value; }
      try { return $this->value = ($this->value)(); } catch (\Throwable $e) {}
  }
  ```
  当 `value` 不是字符串时，`($this->value)()` 会把 `value` 当可调用对象执行：可以是闭包、函数名字符串，也可以是 `[对象, 方法名]` 可调用数组（类名形式只适用于静态方法；`run()` 为非静态并用到 `$this`，必须传对象实例）。原文选择 `value = [IndexAction 实例, "run"]`，并给同一实例的 `checkAccess`/`id` 赋值，从而在 `run()` 内执行 `call_user_func($this->checkAccess, $this->id)` 达到命令执行。
- **调用栈证据**：原文 img/02 的调用栈自下而上为 `UnicodeString->__wakeup → normalizer_is_normalized (bootstrap.php:15) → Normalizer::isNormalized → LazyString->__toString → yii\rest\IndexAction->run`，证明 `__toString` 被 normalizer 的字符串参数强制触发，且 `value` 的可调用数组成功执行。
- **为什么成立**：`__wakeup` 是反序列化自动调用的魔术方法；normalizer 的类型要求把“对象”强制转成字符串；LazyString 的 `__toString` 又提供了动态调用原语。三步组合不需要任何用户交互，且中间没有类型/类名白名单检查。
- **依赖与边界**：需要目标加载 `symfony/string`（或包含 UnicodeString/LazyString 的等价代码）以及 normalizer 函数（intl 扩展或 polyfill）；`value` 的可调用形式需在目标 PHP 版本/上下文允许（闭包需可序列化，如 Opis\Closure；可调用数组需类/方法可访问）。原文未给出序列化 POC 与版本，链由调用栈验证。

## 触发条件

- 存在用户可控的 `unserialize()` 入口（或 Phar/会话等反序列化触发）。
- 目标 classpath 中存在 `Symfony\Component\String\UnicodeString` 与 `LazyString`，且 `normalizer_is_normalized` 可用（intl 扩展或 symfony/polyfill-intl-normalizer）。
- 攻击者能构造对象图（属性名/可见性与目标版本一致），并能提供可调用的 `value`（可调用数组或可序列化闭包）。
- 目标没有对 `unserialize` 做 `allowed_classes` 白名单限制。

## 利用步骤

1. 确认反序列化入口与 Symfony String 组件版本/类是否存在。
2. 构造对象图（伪代码，属性名按目标版本源码核对）：
   ```text
   Symfony\Component\String\UnicodeString:
       string = Symfony\Component\String\LazyString
   Symfony\Component\String\LazyString:
       value = [IndexAction 实例, "run"]    # 或可序列化闭包
   yii\rest\IndexAction:
       checkAccess = "system"
       id = "<命令>"
   ```
3. 用同名同可见性的 stub 类序列化后提交；若目标没有 `IndexAction`，可把 `value` 换成 `"phpinfo"` 等函数名或包含任意 sink 的可调用数组。
4. 观察命令回显/副作用；用断点或调用栈确认 `UnicodeString::__wakeup → normalizer_is_normalized → LazyString::__toString` 路径。
5. 按授权范围验证后停止，不批量利用。

## PoC

原文未给出完整序列化 POC，调用栈证据：

```text
yii\rest\IndexAction->run
Symfony\Component\String\LazyString->__toString          LazyString.php:103
Symfony\Polyfill\Intl\Normalizer\Normalizer::isNormalized  Normalizer.php:47
normalizer_is_normalized                                   bootstrap.php:15
Symfony\Component\String\UnicodeString->__wakeup           UnicodeString.php:350
```

核心 gadget（按目标版本核对属性名/可见性）：

```php
// 结构示意，非可直接运行的序列化串
UnicodeString->string = LazyString;
LazyString->value = [$indexAction, 'run'];   // IndexAction 对象实例（非静态方法需 $this）
IndexAction->checkAccess = 'system';
IndexAction->id = '<command>';
```

## 变体与关联

- **与 [[web-php-deserialization-codeception-runprocess-pop-chains]] 的差异**：该卡也使用 LazyString 的 `__toString` 动态调用闭包，但入口是 `RunProcess::__destruct` 经 `UniqueGenerator::__call → serialize($res) → __sleep` 触发；本卡入口是 `UnicodeString::__wakeup`，由 `normalizer_is_normalized` 的字符串参数强制触发 `__toString`，属于不同入口与跳板组合。
- **与 [[web-php-deserialization-yii2-batchqueryresult-dbsession-indexaction-pop]] 的差异**：该卡是 Yii2 BatchQueryResult/DbSession 链；本卡是 Symfony String 起点，仅共用 `IndexAction::run` 这一终点。
- **变体**：`value` 可为函数名字符串（`"phpinfo"`）、闭包（需 Opis\Closure 等可序列化实现）、`[对象, 方法]` 可调用数组；也可把 normalizer 换成其它“强制字符串参数”的函数（`strlen`、字符串拼接、`preg_match` 等）来触发 `__toString`。
- **方法论**：见 [[code-analysis-vuln-discovery-php-pop-chain-manual-tracing]]。
- **边界**：目标 PHP 对 normalizer 参数做严格类型检查且不触发 `__toString`、`allowed_classes` 白名单、缺少 LazyString/UnicodeString 类或 intl/polyfill 不可用时链不成立。

## 检测与防御

- 应用侧：禁止对用户输入直接 `unserialize()`，使用 `allowed_classes` 白名单或 JSON；升级/移除不必要的 Symfony String 组件与可序列化闭包库。
- 代码审计：搜索 `__wakeup`/`__destruct` 中把可控属性传给“要求字符串”的函数（`normalizer_is_normalized`、`strlen`、`preg_match`、字符串拼接等），再追踪 `__toString` 中是否有动态调用（`($this->value)()`、`call_user_func`）。
- 检测：请求中出现 `O:` 序列化对象与 `LazyString`/`UnicodeString` 类名；反序列化后紧接命令执行/异常；对 `unserialize` 输入做长度/字符与类名白名单告警。
