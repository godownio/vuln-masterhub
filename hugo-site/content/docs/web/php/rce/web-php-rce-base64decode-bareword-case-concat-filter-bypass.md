---
id: web-php-rce-base64decode-bareword-case-concat-filter-bypass
title: PHP 注入点过滤引号/强制小写/限长时的字符串构造：base64_decode 裸常量 + strtoupper/strtolower 分片拼接写一句话
type: scenario
domain: web
path: web/php/rce
technique: base64decode-bareword-case-concat-filter-bypass
tags:
- php
- rce
- filter-bypass
- base64
- bareword-constant
- webshell-write
- file-put-contents
cve: []
severity: high
confidence: low
status: verified
created: '2026-12-09'
updated: '2026-12-09'
verification:
  verified_by: verifier-V1013
  verified_at: '2026-12-09T23:04:44+08:00'
  notes: 已对照原文与16张截图逐项核对：post() 过滤引号/强制小写/限长、base64_decode 裸常量免引号(MTIz)、strtoupper/strtolower 分片还原大小写、.拼接规避长度、file_put_contents 第三参 8 追加写入，PoC 串与原文 payload 完全一致（a{};file_put_contents(base64_decode(strtoupper(mti).strtolower(ud).strtoupper(h).strtolower(h0)),base64_decode(strtoupper(xs).strtolower(k).strtolower(7)),8);class a）。卡内已注明 PHP8+ 裸常量报错、原文未给解码后文件名/内容明文与注入上下文；confidence=low 合理。前台注入 Host 绕过部分为 skip 项（已有卡覆盖），不在本卡范围。
url: /docs/web/php/rce/web-php-rce-base64decode-bareword-case-concat-filter-bypass/
draft: false
kb_aliases:
- base64_decode 免引号
- 裸常量字符串
- strtoupper 分片还原大小写
- 引号过滤绕过写 webshell
- 小写过滤绕过
- 长度限制分片拼接
- file_put_contents 追加写入
---

## 一句话结论

当 PHP 后台的代码注入点用 `$this->post('name')` 之类的方式取值，会过滤单引号/双引号、把数据强制转小写并限制长度，导致无法在 payload 里直接写字符串字面量时，可以完全不用引号构造字符串：利用 `base64_decode()` 接受裸字母数字常量（`base64_decode(MTIz)` 等价于 `base64_decode('MTIz')`，PHP 8 之前），用 `strtoupper()`/`strtolower()` 在运行期还原被强制小写掉的大写字符，并把 base64 串切成多段用 `.` 拼接以规避长度限制；最后通过 `file_put_contents(base64_decode(<文件名串>), base64_decode(<内容串>), 8)` 追加写入新的一句话木马。

## 原理

- **裸常量就是字符串**：PHP 8 之前，未定义的裸词常量（bareword，如 `MTIz`、`mti`）在表达式里会被当作同名字符串并给出 notice；因此 `base64_decode(MTIz)` 与 `base64_decode('MTIz')` 结果相同。这条语法让 payload 在“引号被过滤”时仍能表达字符串。
- **强制小写怎么办**：过滤器把输入转小写后，base64 中需要的大写字母无法直接写出；但 `strtoupper(mti)` 这类调用不需要引号，运行期返回 `MTI`，`strtolower(...)` 同理。把每个片段按“需要大写的用 strtoupper、需要小写的用 strtolower”包裹，再以 `.` 拼接，就能在运行期还原任意大小写组合的 base64 串。
- **长度限制怎么办**：过滤按单次请求的数据长度限制，将 base64 串拆成多个短片段拼接（如 `strtoupper(mti) . strtolower(ud) . strtoupper(h) . strtolower(h0)`），每个片段都很短；若总长度仍超限，可用 `file_put_contents` 的第三个参数 `8`（`FILE_APPEND`）分批追加写文件，跨请求累加内容。
- **为什么选 base64_decode**：它把“构造文件内容/文件名”简化为“拼一段 base64 字符串”，而 base64 字母表只有字母数字与 `+/=`，不含引号、空格和多数敏感符号，天然避开基于明文关键字的过滤；解码发生在运行期，过滤器看到的是无害片段。
- **写入效果**：`file_put_contents($filename, $content, 8)` 将内容追加写入指定路径；配合前面的 `a{}; ... ;class a` 之类的注入上下文闭合，即可在目标 PHP 代码中执行该语句并落地一句话木马。
- **边界**：裸常量特性在 PHP 8+ 会抛 `Error: Undefined constant`，该绕过通常只适用于 PHP 7/5 目标（或目标恰好定义了同名常量）；原文未给出注入函数上下文、目标 PHP 版本与请求样例，`123.txt` 等文件名的可用性取决于目标是否能 include/解析该文件。

## 触发条件

- 存在 PHP 代码注入点（eval/assert/create_function/动态拼接类体/回调参数等），注入值经过过滤器：过滤单双引号、强制小写、限制单次长度。
- 目标 PHP 版本低于 8（裸常量可用），或目标定义了与 payload 片段同名的常量。
- 注入上下文允许使用函数调用与 `.` 拼接、允许调用 `file_put_contents`（未被 disable_functions 禁用）。
- 攻击者能把完整 payload 分成满足长度限制的片段（含字段名等固定部分）。

## 利用步骤

1. 确认过滤行为：提交带单/双引号、大小写字母与超长字符串的测试值，观察引号被剥离、输出变小写、长度被截断。
2. 准备要写入的文件名与一句话内容的 base64 串；例如文件名 base64 为 `MTIudHh0`、内容 base64 为另一串（按目标需求生成）。
3. 把每个 base64 串拆成若干短片段，逐段决定用 `strtoupper()` 还是 `strtolower()` 包裹，使运行期拼回原大小写；用 `.` 连接。
4. 构造语句：`a{};file_put_contents(base64_decode(<文件名片段拼接>),base64_decode(<内容片段拼接>),8);class a`（闭合上下文部分按实际注入点调整）。
5. 发送 payload；若长度仍不够，改多次请求用 `8`（FILE_APPEND）分批追加；随后访问/包含落盘文件验证一句话是否生效。
6. 记录过滤器行为与 payload 分片方式，作为同类注入点的复用模板。

## PoC

原文后台 RCE 绕过 payload（按原文整理）：

```php
a{};file_put_contents(base64_decode(strtoupper(mti) . strtolower(ud) . strtoupper(h) . strtolower(h0)),base64_decode(strtoupper(xs) . strtolower(k) . strtolower(7)),8);class a
```

说明：`strtoupper(mti)` → `MTI`、`strtolower(ud)` → `ud` 等片段拼接后在运行期还原 base64 串；第三参数 `8` 为 `FILE_APPEND` 追加写。原文未给出各片段解码后的文件名/内容明文与注入点函数上下文，payload 需按实际目标调整；该语法依赖 PHP 8 之前对裸常量的处理。

## 变体与关联

- 变体：用 `chr()`、八进制/十六进制转义、变量函数、`base64_decode` 的其他编码层（base32/hex）构造字符串；过滤关键字时再叠加 `strrev`/`implode` 等拼接方式。
- 变体：长度限制更严时，把 payload 拆到多个请求并按 `FILE_APPEND` 顺序写入；或先写 .htaccess/配置再写 shell。
- 关联：`[[web-php-rce-chr-concat-variable-function-blacklist-bypass]]`（chr 拼接绕过关键字黑名单，同为“无引号构造字符串”思路）；`[[web-php-rce-put-contents-exit-prefix-filter-matrix-alternatives]]`（file_put_contents 在过滤条件下的替代写法）；`[[web-php-rce-call-user-func-leading-backslash-blacklist-bypass]]`（回调/黑名单绕过类）。
- 边界：PHP 8+ 裸常量报错；原文未证明写入文件可被解析执行（示例为 .txt），需结合 include/文件包含或重命名；payload 中的类闭合部分依赖注入上下文。

## 检测与防御

- 检测：请求参数中出现大量 `strtoupper(`/`strtolower(`/`base64_decode(` 片段拼接；参数被强制小写后仍出现运行期大小写函数；同一来源短时间内多次向同一路径追加写入。
- 防御：不要执行用户输入拼成的 PHP 代码（从根本上消除代码注入）；使用 `disable_functions` 禁用 `file_put_contents` 等危险函数；过滤函数名与拼接符，不只过滤引号；升级到 PHP 8+ 并保持对裸常量报错；应用层监控文件写入与 webshell 特征。
- 响应：发现写入后隔离主机、删除落地文件、审计访问日志定位注入点，检查同目录新增文件与计划任务/自启动项。
