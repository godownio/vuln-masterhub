---
id: web-php-deserialization-sleep-controlled-name-private-property-leak
title: PHP __sleep 返回属性名受控：用 \0父类名\0属性名 把父类私有属性带进 serialize() 输出
type: scenario
domain: web
path: web/php/deserialization
technique: php-sleep-controlled-property-name-private-leak
tags:
- php
- serialize
- sleep
- private-property
- information-disclosure
- magic-method
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-12'
updated: '2026-12-13'
verification:
  verified_by: V1100
  verified_at: '2026-12-13T00:52:54+08:00'
  notes: 已对照原文关卡12全文与2张图片核对，__sleep返回请求参数%00FLAG%00f带出父类private属性的机制与原文一致；标题别名正文已核对；保留medium置信度
url: /docs/web/php/deserialization/web-php-deserialization-sleep-controlled-name-private-property-leak/
draft: false
kb_aliases:
- __sleep 属性名可控
- serialize 泄露父类私有属性
- 序列化输出带出 private 属性
- '%00类名%00属性名'
- 序列化信息泄露
---

## 一句话结论

当应用把 `serialize($obj)` 的结果返回给用户、且 `__sleep()` 返回的属性名列表里有攻击者可控的字符串时，攻击者把名称写成 `\0声明该属性的父类名\0私有属性名`（NUL 字节经 URL 用 `%00` 传输），序列化器会按该名称定位到父类声明的 private 属性槽并把其值写进序列化串，攻击者据此读取本不可见的私有状态（密钥、缓存款、flag 等）。

## 原理

- `serialize()` 执行前会调用对象的 `__sleep()`，其返回数组逐项被当作“要序列化的属性名”：序列化器按名字在对象属性表中查找并取值，只输出这些属性。因此 `__sleep()` 的返回值就是序列化范围的“白名单”。
- PHP 属性在内部按作用域改名存储：`public` 为 `属性名`；`protected` 为 `\0*\0属性名`；`private` 为 `\0声明该属性的类名\0属性名`。序列化串中这个名字按其字节数计入长度（如 `\0FLAG\0f` 是 7 字节）。
- 子类的 `__sleep()` 返回 `\0父类名\0属性名` 时，序列化器在对象属性表中能匹配到父类声明的 private 槽，于是该 private 属性的值被正常序列化输出。也就是说，类外不可访问只约束 PHP 代码的读写语法，不约束序列化器内部按名字取值。
- 该手法的本质是“序列化 oracle / 信息泄露”：攻击者通过可控的属性名选择器决定把哪些（本应隐藏的）属性打印出来，不需要 `unserialize()` 入口就能拿到值。
- 若返回的名字在对象属性表中不存在，PHP 只发 notice（PHP 7）或跳过，不会凭空产生值；因此必须指到真实声明的私有属性。

## 触发条件

- 代码对含敏感私有属性的对象调用 `serialize()`，且结果对攻击者可见（接口回显、调试/错误页、模板输出、缓存键拼接等）。
- `__sleep()`（或 PHP 8 的 `__serialize()` 键名）返回的属性名列表包含请求参数等攻击者可控字符串，例如 `return ['a', $_GET['name']]`、`array_keys($this->userInput)`。
- 敏感属性真实存在于类（或其父类）的属性表中；父类 private 属性最典型。
- NUL 字节能穿过传输层：URL 中写 `%00`、POST body 中 urlencode 即可；框架或 WAF 若剥离 `%00`/`\0` 则失效。

## 利用步骤

1. 审计源码，定位 `serialize()` 调用点与 `__sleep()`/`__serialize()` 实现，确认返回列表是否混入用户输入。
2. 从类定义中找出目标（父类）private 属性名与声明它的类名。
3. 把可控项设为 `%00<声明类名>%00<属性名>` 后提交（GET/POST 均可，确保URL解码后保留 NUL 字节）。
4. 在返回的序列化串中按 `s:<len>:"\0类名\0属性名";s:<len>:"<值>";` 读取值；多个属性拼起来往往就是完整秘密。
5. 若输出缺项或报 notice，依次核对：类名大小写与命名空间、属性是否真在父类中声明、NUL 是否在传输/过滤中被截断。

## PoC

自写最小演示（非真实目标）：

```php
<?php
class Base {
    private $secret = 'S3cr3t';
    public $x = 'x';
}
class Child extends Base {
    public $h = 'h';
    public function __sleep() {
        // 第二个名字来自请求参数：攻击者可控
        return ['h', $_GET['name']];
    }
}
echo serialize(new Child());
// 请求 ?name=%00Base%00secret
// 输出含：s:12:"\0Base\0secret";s:6:"S3cr3t";（\0 为真实 NUL 字节）
```

读取结果：`\0Base\0secret` 为 12 字节（1+4+1+6），`S3cr3t` 即父类 private 属性的值。

## 变体与关联

- **protected 属性**：名称格式为 `\0*\0属性名`；public 属性直接用属性名即可（无需 NUL）。
- **__serialize()（PHP 7.4+）**：返回 `[属性名 => 值]` 数组，键名若受用户控制，同样可把父类私有属性名写进键；若值也可控还可能污染序列化输出（如伪造缓存键里的字段）。
- **与反序列化方向的区别**：[[web-php-deserialization-public-name-private-property-assign]] 讲的是 `unserialize()` 输入侧用公有名写 private 槽；本卡是 `serialize()` 输出侧用 mangled 名读 private 值，方向相反、入口与危害都不同。
- **同类信息泄露**：对象的 `__debugInfo()`/`var_dump()`、`jsonSerialize()` 若把属性名单做成受控，也会造成选择性泄露。
- **关联**：[[web-php-deserialization-reflection-private-property-payload]] 是构造 payload 时用反射改私有属性，属“写”；本卡属“读”。

## 检测与防御

- 不要把 `serialize()` 的结果直接返回给客户端，也不要拿它拼错误页、调试输出或可被用户读到的缓存键。
- `__sleep()`/`__serialize()` 只返回写死的属性名常量列表，绝不引入 `$_GET`/`$_POST`/`$_COOKIE` 等外部输入。
- 敏感字段不要作为实际属性挂在会被序列化的对象上；必须输出时显式构造安全视图数组。
- 监控：请求参数中出现 `%00`/`%2500`/`\0` 转义，或响应序列化串中出现 NUL 字节、`s:..:"\0..\0..` 形态，均可作为异常信号。
