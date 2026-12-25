---
id: web-php-deserialization-phar-single-strreplace-nested-prefix-bypass
title: phar:// 单次 str_replace 剥离绕过：phphar://ar:// 在一次替换后重新拼出 phar:// 包装器
type: scenario
domain: web
path: web/php/deserialization
technique: phar-single-strreplace-nested-prefix-bypass
tags:
- php
- phar
- deserialization
- wrapper
- filter-bypass
- waf-bypass
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1157
  verified_at: '2026-12-13T13:16:54+08:00'
  notes: 已对照原文与 put_image 源码核对；单次 str_replace 剥离后由 ph 与 ar:// 拼回 phar:// 的构造可执行，卡片明确它只绕剥离型清洗、不绕无条件子串拒绝，边界说明准确
url: /docs/web/php/deserialization/web-php-deserialization-phar-single-strreplace-nested-prefix-bypass/
draft: false
kb_aliases:
- 嵌套 phar 前缀
- phar 单次替换绕过
- phphar://ar://
- str_replace phar 绕过
- 循环校验缺失
- phar 前缀剥离还原
---

## 一句话结论

当代码用一次 `str_replace('phar://', '', $url)` 试图“清洗”路径再交给 `readfile`/`file_get_contents` 时，该替换只做单趟、不重扫结果；构造 `phphar://ar://path/file.jpg`（即 `ph` + `phar://` + `ar://path/file.jpg`），被删去的只是中间的 `phar://`，两侧拼接后恰好还原为 `phar://path/file.jpg`，phar 反序列化照常触发。

## 原理

- PHP 的 `str_replace` 对 subject 左到右扫描、替换所有**不重叠**的匹配，**不会对替换后的结果再次扫描**（不是递归清洗）。因此只要匹配片段被删掉后能由剩余字符“拼回”目标字符串，就能穿过一次替换。
- 构造方式：输入 `ph` + `phar://` + `ar://path/file.jpg`。字符串中实际被识别的匹配是从第 3 个字符开始的 `phar://`；替换为空后，前缀 `ph` 与后缀 `ar://path/file.jpg` 直接相连，得到 `phar://path/file.jpg`。
- 为什么放在图片路径上：很多入口在替换前还有“必须像图片/必须以图片后缀结尾”的检查；嵌套串以 `.jpg` 结尾即可同时满足后缀检查与替换后的 phar 包装器，且 `pathinfo()` 也能取到 `jpg` 扩展名。
- 这一绕过的边界要分清：它绕过的是“**替换/剥离**”型清洗，不是“直接拒绝包含 `phar://` 子串”的检查——嵌套串里确实含有字面量 `phar://`，若守卫无条件拒绝该子串，本写法同样会被拦。只有当守卫按其它条件（如图片后缀白名单、仅匹配开头 `^phar://`、先替换后检查等）放行时，替换还原才有意义。
- 同类思路可推广到其它“单次删除某个前缀/关键字再使用”的清洗：例如只做一次 `str_replace('php://','')`、`str_replace('../','')` 的代码，都可能用嵌套构造在删除后拼回危险串。

## 触发条件

- 应用对文件路径只做一次 `str_replace('phar://','')`（或等价的一次性删除）后直接进入 `readfile`/`file_get_contents`/`include` 等会解析包装器的函数。
- 守卫不无条件拒绝 `phar://` 子串：例如要求路径以图片后缀结尾（`.jpg`/`.png`）、只检查是否以 `phar://` 开头、或检查与替换发生在不同参数上。
- 攻击者能上传/放置带恶意 metadata 的 phar 文件，目标 PHP 在打开 `phar://` 时会反序列化 metadata（PHP < 8.0），且 classpath 有可用 gadget。
- 替换的实现与字符串拼接行为可预测（PHP `str_replace` 单趟、不递归）。

## 利用步骤

1. 定位清洗点：搜索 `str_replace('phar://','',$x)`、`preg_replace` 等一次性删除后再打开文件的代码，确认删除与打开之间没有再次检查或规范化。
2. 确认前置守卫：若它要求图片后缀，就让 payload 以 `.jpg`/`.png` 结尾；若它只匹配开头 `phar://`，嵌套串天然不以 phar 开头。
3. 构造嵌套串：`ph` + `phar://` + `ar://<上传文件路径>`，即 `phphar://ar://<path>.jpg`；本地用同语言跑一次替换，确认结果为 `phar://<path>.jpg`。
4. 上传 phar（必要时 gzip 压缩绕内容检测，扩展名改成图片），获得真实路径。
5. 把嵌套串作为参数提交，触发 `readfile`/`file_get_contents`；观察 phar metadata 反序列化造成的副作用（命令执行/写文件）。
6. 若替换函数被调用多次或结果被再次清洗，需要增加嵌套层数或换用外层包装器方案。

## PoC

```php
<?php
// 目标侧等价清洗
$url = $_POST['code'];              // phphar://ar:///var/www/uploads/exp.jpg
$url = str_replace('phar://', '', $url);
readfile($url);                      // 实际打开 phar:///var/www/uploads/exp.jpg
```

```text
输入：phphar://ar:///var/www/uploads/exp.jpg
一次替换后：phar:///var/www/uploads/exp.jpg
```

```python
# 本地验证替换结果（等价语义）
s = "phphar://ar:///var/www/uploads/exp.jpg"
print(s.replace("phar://", ""))   # phar:///var/www/uploads/exp.jpg
```

## 变体与关联

- 变体：用多次嵌套适配多次替换；对只删前缀的检查，用重复前缀/外层包装器（`compress.zlib://phar://`、`php://filter/resource=phar://`）也属于“剥离后仍进入 phar”的同一族，见 [[web-php-deserialization-phar-prefix-wrapper-bypass]]。
- 变体：同类单次替换绕过可用于目录穿越（`....//` 经一次 `str_replace('../','')` 后拼回 `../`）等其它字符串清洗场景。
- 关联：[[web-php-deserialization-compressed-phar-include-bypass]]（压缩 phar 绕上传检测）；[[web-php-deserialization-crmeb-image-base64-phar-cells-thinkphp-display-rce]]（该绕过在真实产品触发链中的完整利用）。
- 边界：守卫无条件拒绝 `phar://` 子串、替换被循环执行、替换后做路径规范化/白名单、或 PHP 8+ 不自动反序列化 metadata 时失效。

## 检测与防御

- 检测：路径参数中出现 `phphar`、`ar://`、重复的包装器片段或异常嵌套前缀；上传文件内容为 gzip/phar 容器；打开路径前后不一致的日志。
- 防御：不要用字符串替换“清洗”路径；对用户路径做严格白名单（仅允许服务端生成的 ID/相对路径），并在规范化后拒绝任何包装器；禁用 `phar://`（如通过 `stream_wrapper_unregister`）或升级 PHP 8+；在打开文件前对最终路径再做一次“是否含 `phar://`”的检查。
- 加固：上传文件重命名+重编码；禁止上传目录可被 `readfile` 直接引用；统一使用安全的文件访问封装。
