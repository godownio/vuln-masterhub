---
id: web-php-deserialization-reference-alias-cover-compare-bypass
title: PHP 反序列化：魔术方法内“先覆盖再比较”的条件用序列化引用别名绕过
type: scenario
domain: web
path: web/php/deserialization
technique: php-unserialize-reference-alias-condition-bypass
tags:
- php
- deserialization
- reference
- r-reference
- magic-method
- pop-chain
- condition-bypass
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1093
  verified_at: '2026-12-12T21:47:25+08:00'
  notes: 已对照原文大圣升级之路例核对：鼻嗅爱 __toString 先赋亢金龙=飞天再赋定风珠=落地，引用别名使后赋值覆盖前值落入 elseif 分支；PoC 序列化输出与 PHP 7.3.4 实测一致，控制组 die blocked 复现；无比赛名与来源泄漏
url: /docs/web/php/deserialization/web-php-deserialization-reference-alias-cover-compare-bypass/
draft: false
kb_aliases:
- 引用别名绕过魔术方法条件
- 'R: 引用绕过 if 判断'
- 覆盖-比较条件绕过
- 魔术方法先赋值后比较
- 序列化引用同名属性
---

## 一句话结论

当魔术方法里先把某属性写成固定值、随后又比较该属性来决定分支（写死值必然落入“拦截/失败”分支）时，可在序列化串中用引用标记 `R:` 把该属性与同一方法后文中会被赋值的另一个属性绑定为同一 zval；后续赋值同步覆盖被比较属性，判断落入攻击者期望的分支，POP 链得以继续到下一跳（`__get`、`__set`、`__call` 或最终 sink）。

## 原理

- **引用是序列化格式的一部分**：`serialize()` 遇到两个指向同一 zval 的属性时，第二个输出为 `R:<n>`（`n` 为序列化流中第 `n` 个值的序号）；`unserialize()` 按标记恢复别名。PHP 5/7/8 均支持该语法。
- **覆盖-比较的伪防护**：代码形如 `$this->a = 'up'; $this->b = 'down'; if ($this->a === 'up') { die(); } elseif ($this->a === 'down') { /* 下一跳 */ }`。开发者以为先写死 `a` 后攻击者无法让 `a` 变成 `down`，该分支是死代码，因此“条件不可绕过”。
- **别名打破假设**：一旦 `a` 与 `b` 在反序列化后共享同一个 zval，`$this->b = 'down'` 写入的就是 `a` 的内存；最终 `a === 'down'`，第一个 `if` 为假、第二个为真，控制流进入下一跳。
- **成立前提**仅是“两个属性名都能在序列化对象中出现 + 引用标记被恢复”；属性为 private/protected 时键名按 `\0类名\0名`、`\0*\0名` 规则构造即可，引用标记本身与可见性无关。
- **在完整链条中的位置**（本例所属链）：`__wakeup` 中 `return $this->x()` 把属性当函数调用触发 `__invoke` → `__invoke` 先过 `is_numeric($x) && md5($x) == 0` 弱比较门槛，再 `echo` 属性触发 `__toString` → `__toString` 内即本卡的覆盖-比较，绕过读取下一属性触发 `__get` → `__get` 给未定义属性赋值触发 `__set` → `__set` 调用不存在的方法触发 `__call` → `__call` 用 `call_user_func` 执行命令。前后各环属常规魔术方法链，本卡只负责“覆盖-比较”这一环。

## 触发条件

- 存在攻击者可控的 `unserialize()` 入口（请求参数、Cookie、session、Phar 元数据）。
- 链上某个魔术方法内部有“先给属性写固定值、再比较该属性”的分支，且该方法内之后存在对另一属性的赋值（作为别名伙伴）；若被比较属性之后没有其它写入，则别名无从生效。
- 被比较属性在写死之后、比较之前不会再被直接赋值覆盖为固定值。
- 引用标记能被目标恢复（PHP 5/7/8 默认支持）；`allowed_classes` 白名单或反序列化前的签名校验会让整条链失效。

## 利用步骤

1. 审源码，找魔术方法中的覆盖-比较：形如 `$this->a = 常量; ... if ($this->a == 常量X) die/return; elseif ($this->a == 常量Y) { 下一跳 }`。
2. 确认同一方法里之后还有对另一属性 `b` 的赋值（常见紧邻 if 之前，如 `$this->b = 常量Y`）。
3. 本地按目标类构造对象：`$o->a = &$o->b;`，按需设置 `$o->b` 与后续链对象；`serialize()` 输出中会出现 `s:...:"a";<值>;s:...:"b";R:<n>;`。
4. 核对 `R:<n>` 指向的值序号：序号按序列化流中值出现的顺序计数（对象本身计 1，属性值依次递增，属性名键不计数）；属性顺序或嵌套层级变化都会改变 `n`，以本地 `serialize()` 输出为准。
5. 提交 payload，观察是否走期望分支并触达下一跳；若仍进拦截分支，检查引用是否落在正确的属性名（可见性前缀）上、`n` 是否指错值。

## PoC

最小自测示例（自写演示，非真实目标）：

```php
<?php
class Entry {                        // 起点：析构时把属性当字符串 → 触发 __toString
    public $msg;
    public function __destruct() { echo $this->msg; }
}
class Gate {                         // 覆盖-比较门槛
    public $a; public $b; public $next;
    public function __toString() {
        $this->a = 'up';             // 写死
        $this->b = 'down';           // 与 a 引用别名时，这行覆盖 a
        if ($this->a === 'up') { die('blocked'); }
        if ($this->a === 'down') {
            return 'reached:' . $this->next->anything;  // 读未定义属性 → __get，链继续
        }
        return '';
    }
}
class NextHop { public function __get($n) { return 'GET:' . $n; } }

$e = new Entry();
$g = new Gate();
$g->a = &$g->b;                      // 关键：引用别名
$g->b = 'down';
$g->next = new NextHop();
$e->msg = $g;
echo serialize($e);
```

输出（PHP 7.3.4 本地实测）：

```text
O:5:"Entry":1:{s:3:"msg";O:4:"Gate":3:{s:1:"a";s:4:"down";s:1:"b";R:3;s:4:"next";O:7:"NextHop":0:{}}}
```

`R:3` 指向流中第 3 个值（Entry 对象 = 1，Gate 对象 = 2，`a` 的 `down` = 3）。对照实验：不写引用别名时同一对象序列化为 `a='up'`，写死后必然 `die('blocked')`，`__get` 不可达；写别名时控制流进入第二分支并触发 `__get`。该机制已在 PHP 7.3.4 本机自测通过。

## 变体与关联

- **同原语不同场景**：[[web-php-deserialization-wakeup-reference-alias-bypass]] 用引用别名对抗 `__wakeup` 的属性重置；[[web-php-deserialization-reference-callback-array-constructor-reset]] 用引用绑定回调数组元素跟随属性重置；本卡是“魔术方法内部覆盖-比较”这一第三类用法。
- **门槛叠加**：同一方法若用 `==` 弱比较而非 `===`，还可配合 `0e` 魔法哈希（如 `md5($x) == 0` 取 `240610708`，见 [[web-php-deserialization-double-md5-weak-compare-pop-chain]]）；两种门槛可分别出现在同一条链的不同魔术方法上。
- **变体**：写死的是数组/对象后再做 `count()`/属性访问时，引用同样让后一次赋值生效；按目标结构选择 `r:`（值引用）或 `R:`（对象引用）。
- **边界**：`allowed_classes` 白名单、反序列化前 HMAC 签名校验、或分支前提前 `return`，都会让本手法失效。

## 检测与防御

- **检测**：请求参数中出现 `R:`/`r:` 引用标记，且与特定类名、魔术方法属性名同时出现；序列化串中的引用序号异常指向。
- **修复**：不要对不可信输入调用 `unserialize()`；必须使用时设置 `allowed_classes` 白名单并做 HMAC 签名校验。
- **代码层**：不要用“先写死属性再比较”作为安全边界；可达魔术方法中禁止 `eval`、动态函数调用、文件操作等 sink，条件判断应基于不可被反序列化覆盖的外部状态。
