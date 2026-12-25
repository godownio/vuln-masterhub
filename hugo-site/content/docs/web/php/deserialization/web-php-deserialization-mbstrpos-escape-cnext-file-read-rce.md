---
id: web-php-deserialization-mbstrpos-escape-cnext-file-read-rce
title: mb_strpos 多字节偏移逃逸注入 read_file 对象获取 php://filter 文件读取，再用 CVE-2024-2961 升级 RCE
type: scenario
domain: web
path: web/php/deserialization
technique: mbstrpos-escape-object-injection-cnext-file-read-rce
tags:
- php
- deserialization
- mbstring
- object-injection
- php-filter
- cve-2024-2961
- iconv
- rce
cve:
- CVE-2024-2961
severity: critical
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1168
  verified_at: '2026-12-13T15:34:56+08:00'
  notes: 已对照原文全文与图片09-11及 cnext 脚本核对：subststr 用 mb_strpos/mb_substr 偏移差、%9f 逃逸注入 read_file 对象经 __destruct 的 file_get_contents 读 /etc/passwd（图09-11），再以 php://filter 链接 cnext CVE-2024-2961 升级 RCE；与既有 mb_strpos 逃逸卡、iconv 溢出卡为同入口同 sink 的组合链，独立成立；已按图09把析构条件改为松散比较并补回显前缀。未在本机复现。
url: /docs/web/php/deserialization/web-php-deserialization-mbstrpos-escape-cnext-file-read-rce/
draft: false
kb_aliases:
- mb_strpos 逃逸接 CVE-2024-2961
- 反序列化对象注入 php://filter 读文件
- read_file __destruct file_get_contents
- cnext 文件读升级 RCE
- '%9f 逃逸接 iconv 利用'
---

## 一句话结论

当应用用 `mb_strpos`/`mb_substr` 截取方括号之间内容并 `unserialize`，但方括号黑名单只拦字面量时，攻击者可用 `%9f` 等非法 UTF-8 序列制造偏移差，把内层序列化数据送进 `unserialize`，构造自带 `__destruct` 的 `read_file` 类对象（`filename` 可控）获得 `file_get_contents` 任意文件读；再把该读原语指向 `php://filter` 链，即可接入 CVE-2024-2961（glibc ISO-2022-CN-EXT iconv 堆溢出）的 cnext-exploit，从文件读取升级为 RCE。

## 原理

- **入口逃逸**：典型代码 `$start = mb_strpos($data,"["); $end = mb_strpos($data,"]"); return mb_substr($data,$start+1,$end-1-$start);` 把位置当字符偏移；`%9f` 等非法 UTF-8 使 `mb_substr` 起点比 `[` 后移，截取结果可跳过外层序列化头，直接以内层攻击者数据开头，`unserialize` 忽略尾随垃圾并实例化攻击者对象。
- **对象到文件读**：题目自带类 `read_file{ public $start; public $filename; __destruct(){ if($this->start == "gxngxngxn") echo 'What you are reading is:'.file_get_contents($this->filename); } }`；注入的序列化对象反序列化后，脚本结束析构时按 `filename` 读取任意文件，回显内容。
- **文件读到 RCE**：cnext-exploit 假定存在“支持 `php://filter` 的文件读原语”；它先读 `/proc/self/maps` 与 libc，再构造多段 `dechunk`/`convert.iconv`/`convert.quoted-printable-decode` 过滤器链，把恶意数据塞进 PHP 堆；`convert.iconv.UTF-8.ISO-2022-CN-EXT` 触发 glibc 的 SS2/SS3 转义序列越界写（CVE-2024-2961），配合堆风水改写 `_zend_mm_heap.custom_heap._free` 为 `system`，最后 `system(<chunk>)` 执行命令。
- **为什么成立**：第一阶段只依赖字符串偏移语义差异和 `unserialize` 的“忽略尾部垃圾”特性；第二阶段只依赖文件读函数接受 `php://filter` 包装器（`file_get_contents` 默认支持），两者都不要求目标有额外的代码执行点。
- **版本与边界**：mbstring 偏移表随 PHP 版本变化，需按目标实测（原文用 `%9f` 抵方括号、`%f0` 减字符）；cnext 需要目标 glibc 的 iconv 未打补丁，且 PHP 进程能读到自身 maps 与 libc。

## 触发条件

- 存在 `mb_strpos` 定位 + `mb_substr` 截取 + `unserialize` 的输入处理链，且过滤只拦字面量 `[`/`]`。
- 应用或依赖中存在可用的 `__destruct`/`__wakeup` gadget 能读文件（本题为自带 `read_file` 类）；文件读取 sink 接受 `php://filter`。
- 目标 glibc iconv 存在 CVE-2024-2961，且可从 PHP 进程读取 `/proc/self/maps` 与 libc 文件完成地址解析（ASLR/PIE 不阻碍该链）。
- 攻击者能控制逃逸前缀与内层序列化字符串，并承受 cnext 的长 URL/请求体。

## 利用步骤

1. 审计出 `substrstr()` + `unserialize()` 的链，确认 `read` 参数只被 `preg_match("/\[|\]/i")` 拦截。
2. 实测偏移：在目标 PHP 版本上确定每个 `%9f`/`%f0` 序列对 `mb_substr` 起点的影响；用 `%9f` 数量对齐到内层序列化数据起点。
3. 构造 payload：`%9f`×N + `O:9:"read_file":2:{s:5:"start";s:9:"gxngxngxn";s:8:"filename";s:11:"/etc/passwd";}`，验证 `__destruct` 回显任意文件。
4. 将 `filename` 换成 `php://filter/...` 链（cnext-exploit 的 `build_exploit_path` 生成），通过同一注入点发送；脚本先读 maps/libc，再发送堆风水 + iconv 溢出链。
5. 等待 `sleep` 后验证命令执行（如反弹/写文件），完成 RCE。

## PoC

```http
GET /?start=aaaaaaaa&read=%9f%9f...%9fO:9:"read_file":2:{s:5:"start";s:9:"gxngxngxn";s:8:"filename";s:11:"/etc/passwd";} HTTP/1.1
Host: target
```

后续 RCE 使用 cnext-exploit 脚本，仅需改写 `Remote.send()` 把 `php://filter` 路径塞进同一 `read` 参数；偏移量与 `%9f` 数量按目标实测。未在本机复现。

## 变体与关联

- 与既有卡 [[web-php-deserialization-mbstrpos-mbsubstr-multibyte-offset-escape]] 共用入口逃逸，与 [[web-php-rce-glibc-iconv-iso2022cn-ext-heap-overflow-cve-2024-2961]] 共用文件读→RCE 阶段；本卡描述两者组合的完整链。
- 文件读 sink 可换成 `readfile`、`file`、`show_source` 等；对象注入也可换成 phar 触发以获得同样读原语。
- 若 mbstring 偏移不可用，可寻找其他“长度声明与实际解析脱钩”的入口（如 `str_replace` 字符逃逸、反斜杠转义）接入同一 CNEXT 阶段。

## 检测与防御

- 禁用不必要的 `unserialize`，用 JSON；若必须反序列化，使用 `allowed_classes` 白名单。
- 输入层拒绝非法 UTF-8（`mb_check_encoding`），过滤不要只匹配字面量方括号；对 `mb_strpos`/`mb_substr` 混用做代码审计。
- 文件读取接口禁止 `php://filter` 等包装器（白名单路径、`realpath` 校验），并升级 glibc 修复 CVE-2024-2961。
- 检测：请求中出现大量 `%9f`/`%f0` 与非 UTF-8 字节、序列化对象文本、`php://filter`；进程读取 `/proc/self/maps` 后紧跟超大过滤器链请求。
