---
id: web-php-deserialization-null-to-00-lengthening-hex-escape-callable
title: PHP str_ireplace("\0","00") 变长逃逸：NUL 膨胀同时补齐 S 十六进制转义构造 "\0key\0"，__destruct→__toString→数组可调用触发 readflag
type: scenario
domain: web
path: web/php/deserialization
technique: php-null-to-00-lengthening-hex-escape-callable
tags:
- php
- deserialization
- character-escape
- str-ireplace
- null-byte
- s-hex
- array-callable
- pop-chain
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1176
  verified_at: '2026-12-13T17:57:03+08:00'
  notes: 已对照原文全文与5张截图核对：str_ireplace 将 NUL 替换为 00 的变长逃逸、S 十六进制构造空字节 key、__destruct 触发 __toString 再以数组可调用执行 readflag 均与原文源码及最终 payload 一致；已补充 __toString 需先满足截取结果等于源码固定目标串的前置条件及 nep1 与 nep 参数说明；未在本机复跑
url: /docs/web/php/deserialization/web-php-deserialization-null-to-00-lengthening-hex-escape-callable/
draft: false
kb_aliases:
- NUL 替换 00 字符逃逸
- 字符增多逃逸
- S 十六进制变长构造空字节
- 反序列化数组调用方法
- ($this->b)() 调用
- str_ireplace 序列化长度逃逸
---

## 一句话结论

当应用先 `serialize($obj)`、再 `str_ireplace("\0","00",$ser)`、最后 `unserialize()` 时，序列化串中的每个 NUL 字节被替换成两个字符 `00`，声明长度不变而实际内容变长，形成"变长"字符逃逸；攻击者在可控属性中放入 NUL 使内容膨胀，让解析器在错误位置结束字符串、把尾部重新解析为注入的属性。同一替换还能把 NUL 前的反斜杠补成 `\00`：在 `S:` 十六进制字符串里 `\00` 解码为真实 NUL，从而构造出 `"\0key\0"` 这类无法用普通字符串直接写出的值；再用 `__destruct` 的 `echo $this->str` 触发 `__toString` 中的 `($this->b)()` 数组可调用（`[对象,'方法']`），调用任意公开方法完成文件读写。

## 原理

- **序列化长度语义与变长逃逸**：PHP 序列化 `s:<声明长度>:"<内容>";` 中长度是字节数，`unserialize()` 只按声明长度读取。`str_ireplace("\0","00",...)` 把 1 字节 NUL 换成 2 字节，字符串实际变长而声明长度不变；解析器读完声明长度后期待闭合引号和分号，攻击者把尾部构造成以 `"` `;` 开头，剩余字节就会被当作新的属性/对象结构解析，实现对对象属性的注入。
- **NUL 膨胀量的配平**：原文生成器把一个 `payload_str`（`";s:3:"str";` + 序列化对象 + `;}`）放在可控输入 `c` 的尾部，并在其前面填与 `payload_str` 等长的 NUL；每个 NUL 替换后多出 1 字节，膨胀量恰好与注入结构的长度对齐，解析器读完膨胀后的前缀正好停在预期位置，把 `payload_str` 解析为 `C` 对象的新属性 `str`。
- **S 十六进制构造空字节**：目标类要求 `$this->key === "\0key\0"`。普通 `s:` 字符串无法直接写含 NUL 的内容；把该属性序列化成大写 `S:` 类型后，字符串内支持 `\xx` 十六进制转义。原文把值写成 `"\<NUL>key\<NUL>"`（反斜杠 + NUL 各 2 字节），`str_ireplace` 把其中的 NUL 替换成 `00`，于是源码中的 `\`+`00` 变成 `\00`，`S:5` 解码后正好是 5 字节 `\0key\0`；替换前它按原始字节计长，替换后既完成了逃逸配平又完成了转义补全，一个替换同时服务两处。
- **触发链**：`C::__destruct()` 执行 `echo $this->str`；把 `str` 注入为 `B` 对象即触发 `B::__toString()`；`B::__toString()` 先对 `nep`/`nep1` 做方括号过滤与 `substrstr($_GET['nep1']."[welcome to".$_GET['nep']."CTF]")` 截取，只有结果等于源码中写死的固定目标串才返回 `($this->b)`（原文用 13 个 `%f0` 的 `nep1` 与 `nep=aaNep` 借助多字节偏移使该判断成立，见下文关联），把 `b` 设为 PHP 可调用数组 `array($A对象, 'readflag')`（`[对象, '方法名']` 是合法 callable），即可调用 `A::readflag()`。`A::key` 满足 `"\0key\0"` 后执行任意文件读（原文为 `file_get_contents` + `file_put_contents` 回写同一路径，可先读后覆盖）。
- **为什么可复用**：核心是"对序列化文本做改变长度的替换"+"S 十六进制转义"两个原语的组合；替换函数换成 `str_replace`/`preg_replace`/HTML 实体编码等只要改变长度同样成立，而数组 callable 是无需魔术方法串联就能调用任意公开方法的现成跳板。

## 触发条件

- 代码存在 `serialize()` → `str_ireplace("\0","00")`（或其它改变长度的替换）→ `unserialize()` 的数据流，且反序列化结果来自用户输入。
- 目标类中存在可控属性、`__destruct`/`__toString` 等自动触发方法，以及可调用的公开方法（或可构造 callable 数组）。
- 存在可读/可写的敏感文件或命令执行 sink；文件函数可用。
- 攻击者能在本地复刻序列化结果并精确配平 NUL 膨胀量。

## 利用步骤

1. 审计确认 `serialize` → 替换 → `unserialize` 的顺序与替换字符（本例 NUL→`00`），列出目标类属性与魔术方法。
2. 本地构造对象图：`C->str = B`、`B->b = [A, 'readflag']`、`A->key = "\0key\0"`（序列化后把该字段改成 `S:` 类型以写入十六进制转义）。
3. 按"注入串长度 = NUL 个数"配平：在输入前部放 N 个 NUL，尾部放 `";s:3:"str";` + 序列化后的 B 对象 + `;}`；替换后膨胀 N 字节，解析器恰好把尾部当成新属性。
4. 提交 URL 编码后的 payload（NUL 以 `%00` 发送，反斜杠以 `%5C` 发送）；`C` 反序列化后析构 echo `str`，触发 `__toString` 与数组可调用，执行 `A::readflag`。
5. 把 readflag 方法换成任意可调用方法（如写文件、命令执行）扩大利用；若目标 PHP 版本不支持数组 callable 形式，改为串联 `__invoke`/`__get` 的类图。

## PoC

本地生成（原文思路，省略具体类定义）：

```php
$key = new A();
$key->key = "\\\0key\\\0";              // 反斜杠 + NUL，替换后变成 \00 十六进制
$f = array($key, 'readflag');           // 数组 callable
$reflection = new B();
$reflection->b = $f;
$payload_str = '";s:3:"str";' . serialize($reflection) . ';}';
$obj_len = strlen($payload_str);
$payload = "1" . str_repeat("\0", $obj_len) . $payload_str;
$payload = str_replace('key";s:7:', 'key";S:5:', $payload);   // 改成 S 十六进制
echo urlencode($payload);
```

生成的 `c` 参数形如 `1%00%00...(共 obj_len 个)%22%3Bs%3A3%3A%22str%22%3BO%3A1%3A%22B%22...%3B%7D`；目标 `unserialize` 后 `str` 为 `B` 对象，析构时触发 `[A,'readflag']()`。原文完整请求还同时携带 `&nep1=%f0%f0...`（13 个 `%f0`）`&nep=aaNep`，使 `B::__toString()` 内的截取结果与源码固定目标串相等、callable 分支被进入。说明：按原文生成器与最终 payload 整理，未在本机复跑；NUL 个数与注入串长度需按目标类属性顺序精确配平。

## 变体与关联

- **变长逃逸通用案例**：`str_replace` 短词替换长词的同类链见 [[web-php-deserialization-str-replace-length-lengthening-pop-eval]]；本卡替换的是 NUL→`00`，且替换输出同时补齐 `\00` 转义，构造更隐蔽。
- **变短方向**：长替换短吞掉后续结构见 [[web-php-deserialization-str-replace-length-shortening-escape]]；`S:` 六进制缩短长度见 [[web-php-deserialization-s-hex-null-shortening-location-escape]]。
- **本链的触发前置**：`B::__toString()` 并非无条件调用 callable，它先对 `nep`/`nep1` 做方括号过滤与截取判断，只有截取结果等于源码写死的目标串才返回 `($this->b)()`；原文用 `nep1=%f0...`（13 个 `%f0`）与 `nep=aaNep` 触发 `mb_strpos`/`mb_substr` 多字节偏移使判断成立，该偏移 gadget 的通用原理见 [[web-php-deserialization-mbstrpos-mbsubstr-multibyte-offset-escape]]。
- **callable 数组技巧**：`[对象,'方法']` 可直接被 `$func()` 调用，审计时凡有 `($this->x)()`、`call_user_func($this->x)` 且属性可控的点都可作为"调用任意公开方法"跳板；与 POP 链相比无需 `__invoke`/`__get` 串联。
- **边界**：替换若发生在 `serialize` 之前或使用二进制安全但等长的处理则不成立；`S:` 转义仅在 PHP 反序列化中有效；目标 PHP 版本、类属性顺序与类型声明会影响配平。

## 检测与防御

- 检测：请求中出现大量 `%00`/`\00` 与序列化结构片段（`";s:`、`O:`、`S:`）；反序列化输入经过 `str_ireplace`/`str_replace` 后长度变化；`unserialize` 附近存在替换逻辑。
- 防御：不要对序列化文本做改变长度的替换；如需过滤，先解析到数组/受限对象再校验；使用 `unserialize($data, ['allowed_classes'=>[...]])` 白名单；对序列化数据签名；避免在 `__destruct`/`__toString` 中执行敏感操作；改用 JSON 传输。
