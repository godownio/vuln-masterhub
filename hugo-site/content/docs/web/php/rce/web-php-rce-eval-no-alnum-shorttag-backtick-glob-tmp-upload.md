---
id: web-php-rce-eval-no-alnum-shorttag-backtick-glob-tmp-upload
title: eval 无字母数字绕过：短标签 + 反引号 source glob 匹配上传临时文件执行命令
type: scenario
domain: web
path: web/php/rce
technique: php-eval-no-alnum-shorttag-backtick-glob-tmp-upload
tags:
- php
- rce
- eval
- no-alnum
- waf-bypass
- file-upload
- temp-file
- glob
- backtick
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V925
  verified_at: '2026-11-17T20:28:13+08:00'
  notes: 已对照原文逐段核对：入口 eval($_GET[code]) + preg_match(/[a-z0-9]/i)、payload ?><?=` . /???/????????[@-[]`;?> 与上传文件内容 cat f* 均与原文第五部分一致；?>/<?= 解析切换、反引号等价 shell_exec、/??? 匹配 /tmp 加 8 个问号加 [@-[] 字符类匹配末位大写字母、点号 source 执行无 shebang 文件的机制均成立；文中自增法注明 7.0.12 以上不可用为技术边界，未设 affected_versions。未验证点：未实机复跑；本篇无本地图（4 张 CSDN 外链未归档），无图证据下 confidence medium 恰当。dedup 与 web-php-rce-command-glob-tmp-upload-charclass-source、web-php-rce-regex-whitelist-glob-tmp-upload-exec 为同一临时文件 source 原语但入口不同（eval 代码注入 vs system/shell_exec 命令参数），payload 需短标签加反引号，判新增成立；dup-scan 无涉及 pair。frontmatter 无 sources/source_url。
url: /docs/web/php/rce/web-php-rce-eval-no-alnum-shorttag-backtick-glob-tmp-upload/
draft: false
kb_aliases:
- eval 无字母数字上传临时文件
- 短标签反引号 glob 执行
- ?><?=` . /???/????????[@-[]
- 无字母数字 eval 读 flag
- 上传临时文件 source 执行
---

## 一句话结论

当 `eval($code)` 的黑名单正则封杀全部字母和数字、但放行 `? > < = $ ; ( ) [ ] . /` 与反引号时，可以在同一请求里上传一个内容为 shell 命令的文件（如 `cat f*`），并提交 code=`?><?=`. /???/????????[@-[]`;?>`：`?>` 结束 PHP 模式、`<?=` 把反引号命令的输出 echo 出来，而反引号里的 `. /???/????????[@-[]` 会在 shell 中被 glob 展开为刚上传的 `/tmp/phpXXXXXX` 临时文件并由 `.`（source）执行，从而在不出现任何字母数字的 payload 下执行任意命令、读到 flag。

## 原理

- **`?>` 与 `<?=` 的解析切换**：`eval` 的代码从 PHP 模式开始；遇到 `?>` 后返回输出模式，后续内容作为普通文本输出；`<?=`（PHP 5.4+ 始终可用，不受 short_open_tag 影响）重新进入 PHP 并 echo 表达式结果。因此可以在纯符号 payload 中临时“退出”PHP，把一段 shell 命令交给反引号执行。
- **反引号执行 shell**：PHP 的反引号运算符等价于 `shell_exec`，其内容交给 shell 解析。反引号内只写 `. /???/????????[@-[]`，不含字母数字，可穿过只检查 code 参数的正则。
- **上传临时文件可预测**：multipart 上传的文件在请求处理期间保存为 `/tmp/phpXXXXXX`（`php` + 6 位随机大小写字母），请求结束才删除；同一请求内必然存在。`/???` 匹配 `/tmp`，8 个 `?` 匹配前缀与部分随机位，`[@-[]` 是 ASCII `@` 到 `[` 的字符类（覆盖大写字母），用来在不能写 `[A-Z]` 时表达“随机位中的大写字母”。若本次随机名末位是大写字母即可命中；多个匹配时 shell 会依次 source，通常也不影响结果。
- **`.` 是 shell 内建 source**：它读取文件内容并作为 shell 命令在当前 shell 执行，不要求文件可执行、也不需要 shebang；上传文件内容直接写成 `cat f*` 即可被 source 执行。
- **为什么整体成立**：过滤只作用于 code 参数字符集，上传文件内容不受该正则约束；PHP 对 `?>`、`<?=`、反引号、glob 的解析也不受“禁止字母数字”影响，于是符号 payload 借文件内容补足了字母命令。
- **边界**：需同一请求同时携带上传文件与 code 字段（临时文件请求结束即删）；`[`、`]`、`?`、`/`、`.`、反引号被过滤、临时目录不是 `/tmp` 或临时文件名格式不同、或应用显式删除/移动临时文件时失效。

## 触发条件

- 存在 `eval($_GET/$_POST[...])` 等代码执行点，过滤为「禁止字母与数字」的黑名单（如 `/[a-z0-9]/i`），但未禁止 `? > < = ; ( ) [ ] . /`、反引号等符号。
- 目标允许文件上传，PHP 使用默认临时目录 `/tmp`、临时文件名形如 `phpXXXXXX`，且请求结束前不删除。
- 攻击者能在同一请求中同时提交文件字段与 code 参数（multipart 表单即可）。
- Web 服务器/PHP 版本支持 `<?=`（PHP 5.4+ 默认支持）。

## 利用步骤

1. 分析过滤正则，确认字母数字被禁、符号与反引号可用，且存在文件上传入口。
2. 构造 multipart 请求：文件字段（名任意）内容为要执行的 shell 命令，如 `cat f*`；code 参数提交 `?><?=`. /???/????????[@-[]`;?>`。
3. 服务端 `eval` 后：`?>` 退出 PHP，`<?=` 内反引号执行 shell，glob 展开到本次上传的临时文件，`.` source 执行文件内容 `cat f*`，输出经 `<?=` echo 回显。
4. 若未命中（随机文件名末位不是大写字母），重试或调整 `?` 数量与字符类范围；若 `[` 被过滤可尝试 `*` 通配（`/???/????????*`，前提是 `*` 未被禁）。
5. 将文件内容换成 `ls`、`cat flag.php` 等逐步验证与读取目标。

## PoC

```python
import requests

url = "http://target/test.php?code=" + requests.utils.quote("?><?=` . /???/????????[@-[]`;?>")
files = {"file": ("x.txt", "cat f*")}
print(requests.post(url, files=files).text)
```

```http
POST /test.php?code=%3F%3E%3C%3F%3D%60.%20%2F%3F%3F%3F%2F%3F%3F%3F%3F%3F%3F%3F%3F%5B%40-%5B%5D%60%3B%3F%3E HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----X

------X
Content-Disposition: form-data; name="file"; filename="x.txt"

cat f*
------X--
```

说明：以上请求按原文流程整理，未在本库对真实目标执行；仅在授权/CTF 环境使用。

## 变体与关联

- **同一临时文件 glob 原语的其他入口**：`system($_GET[c])` 直接提交 `. /???/????????[@-[]` 见 [[web-php-rce-command-glob-tmp-upload-charclass-source]]；白名单只允许 `. / * t 空格` 时用 `. /t*/*` 见 [[web-php-rce-regex-whitelist-glob-tmp-upload-exec]]。本卡差异在于入口是 `eval` 且用 `?><?=` + 反引号把纯符号 payload 交给 shell。
- **无字母数字构造的其他算子**：异或见 [[web-php-rce-no-alnum-xor-encoded-string-construction]]，按位或见 [[web-php-rce-no-alnum-bitwise-or-string-construction]]，取反见 [[web-php-rce-no-alnum-bitwise-not-chinese-char]]，自增见 [[web-php-rce-no-alnum-self-increment-variable-function]]；这些方法直接构造 PHP 函数名/变量名，本卡则借上传文件承载字母命令。
- **短标签/数据流变体**：`data://` 包装器的 `<?=` 短标签利用见 [[web-php-file-inclusion-data-wrapper-short-tag-rce]]。
- **边界**：临时文件可能在 PHP 配置（`upload_tmp_dir`）或容器中被放到别处，可先用 `?` 枚举 `/???`、`/???/???` 等路径再调字符类。

## 检测与防御

- **防御**：不要 `eval` 用户输入；若必须，使用严格白名单而非“禁止字母数字”黑名单，并禁止 `?>`、`<?=`、反引号、`[` 等符号。
- **防御**：上传后立即 `move_uploaded_file` 重命名并移出临时目录，请求结束前删除不再需要的临时文件；限制上传类型/大小。
- **检测**：eval 参数中出现 `?>`、`<?=`、反引号与 `/???` 等 glob 特征；同一请求同时包含文件上传与代码参数；`/tmp/php*` 被 shell 读取/执行的审计事件（auditd/eBPF）。
- **加固**：WAF 覆盖“短标签 + 反引号 + glob 字符类”组合；PHP 侧禁用 `shell_exec`/反引号（disable_functions），以最小权限运行 PHP-FPM。
