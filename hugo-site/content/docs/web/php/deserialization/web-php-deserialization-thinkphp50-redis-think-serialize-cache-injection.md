---
id: web-php-deserialization-thinkphp50-redis-think-serialize-cache-injection
title: 'ThinkPHP5 Redis 缓存 think_serialize: 前缀触发反序列化：SSRF 经 dict 写入恶意缓存值，\x00/冒号受限时用 bitop not 取反两次走私'
type: scenario
domain: web
path: web/php/deserialization
technique: thinkphp50-redis-think-serialize-cache-injection
tags:
- php
- thinkphp
- deserialization
- redis
- ssrf
- dict
- bitop
- cache
- rce
cve: []
severity: critical
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
affected_versions: ThinkPHP 5.0.24（原文标记）
verification:
  verified_by: V1193
  verified_at: '2026-12-13T22:45:48+08:00'
  notes: '已对照原文全文与24张图片核对：Redis 缓存驱动 get() 的 think_serialize: 前缀 + unserialize(substr(...,16))、dict 协议问号截断与反斜杠零报错、bitop not 两次取反走私、UCS-2LE.UCS-2BE 与 UCS-4LE.UCS-4BE 过滤器实测、gopher 二次解码与 RESP 数组传 00、bitfield 变体均与原文及截图一致。affected_versions 按原文明确表述（目标版本 5.0.24，该版本存在已知反序列化写文件漏洞）填 ThinkPHP 5.0.24。confidence 保持 medium 符合原文对 strict 模式落盘为空的推测性质。dedup 仅自身 duplicate，其余为不同入口/链的 related，保留'
url: /docs/web/php/deserialization/web-php-deserialization-thinkphp50-redis-think-serialize-cache-injection/
draft: false
kb_aliases:
- think_serialize 反序列化
- Redis 缓存投毒触发反序列化
- bitop not 走私二进制
- dict 协议写缓存
- ThinkPHP Redis 缓存注入
- SSRF Redis 反序列化
---

## 一句话结论

当 ThinkPHP5 使用 Redis 作缓存、且 SSRF 能触达本机 Redis 时，可向业务读取的缓存键写入以 `think_serialize:` 开头的恶意序列化数据——缓存驱动 `get()` 对这类值执行 `unserialize(substr($value,16))`——从而触发 TP5.0.24 反序列化链写文件拿 Shell；若 SSRF 只能走 `dict://`、无法直接传 `\x00`、`:` 等字节，可先把整段 payload 按位取反后存入、再用 Redis `bitop not` 取反还原，绕过协议的字符限制。

## 原理

- **缓存驱动的反序列化入口**：ThinkPHP5 的 Redis 缓存驱动读取时，若值以 `think_serialize:` 开头，就截掉 16 字节前缀后 `unserialize()`，否则按普通值返回。攻击者只要把恶意序列化串写进业务会读取的缓存键，就能在应用反序列化时触发 gadget 链。
- **SSRF 到 Redis**：目标代码 `httpGet($url)` 直接用 curl 请求用户可控 URL，未限制协议。先用 `file://` 读取 `application/config.php` 拿到缓存配置（type=Redis、port=6379、prefix 为空、密码为空），再用 `dict://127.0.0.1:6379/info` 执行 Redis 命令并拿到回显；`gopher://` 在该 ThinkPHP 版本因布尔返回触发异常无回显，dict 更稳。
- **dict 协议的字符限制**：dict 一次只能带一条命令、不能带换行；URL 里的 `?` 会被当作 query 分隔符截断载荷，`\x00` 会让 curl 报 `Curl option contains invalid characters (\0)`，`:` 被按字段切分；且 dict 会在命令后自动追加 `QUIT`（抓包可见）。
- **bitop not 取反走私**：对完整 payload（`think_serialize:` + `serialize(gadget)`）逐字节按位取反：`\x00`→`\xff`、`:`→`\xc5`、`?`→`\xc0`，取反后的字节流不再含 dict 受限字符，可直接 `dict://.../set:tmp:<取反数据>` 存入临时键；再执行 `dict://.../bitop:not:<目标缓存键>:tmp`，Redis 对临时键按字节取反写回目标键，目标键即恢复为原始 `think_serialize:` 序列化数据。
- **触发与写文件**：业务读取该缓存键时触发 `unserialize`，走 TP5.0.24 的 Windows→Pivot→Output→Memcached→`File::set` 链，最终 `file_put_contents` 写入带 `<?php exit();` 死亡前缀的文件；写侧用 `php://filter/convert.iconv.UCS-2LE.UCS-2BE` 两字节翻转把前缀与载荷打乱、让载荷在落盘后成为可执行 PHP（UCS-4LE.UCS-4BE 因目标侧长度/严格模式问题落盘为空，原文实测后改用 UCS-2）。
- **gopher 的编码补充**：gopher 会自动 URL 解码一次，`%253a`→`:`、`%2500`→`\x00`，因此 RESP 数组形式可以传 `\x00`；redis-cli 会把 inline 命令转成 RESP 数组发送（抓包可见），直接把抓到的 inline 报文导入 Redis 可能无效，需要按 RESP 数组构造。

## 触发条件

- ThinkPHP 5.0.x（原文为 5.0.24）使用 Redis 作缓存，且缓存驱动按 `think_serialize:` 前缀执行反序列化。
- 存在可访问本机或内网 Redis 的 SSRF（dict 或 gopher 可用），或可直接连接 Redis（未授权/空密码）。
- 攻击者能确定业务会读取的缓存键名（cache key 及 prefix 配置）。
- TP5.0.24 反序列化 gadget 可用；写入路径可被 Web 账户写且能被 PHP 解析；php://filter 与 iconv 可用。

## 利用步骤

1. `file://` 读取配置文件，确认 Redis 地址、端口、密码（原文为空）与缓存 prefix。
2. `dict://127.0.0.1:6379/info` 确认 Redis 可达与版本；gopher 无回显时改用 dict。
3. 生成 TP5.0.24 `File::set` gadget 序列化数据，前面拼 `think_serialize:`（path 设为 `php://filter/convert.iconv.UCS-2LE.UCS-2BE/resource=...`）。
4. 用脚本把整段 payload 按位取反，`dict://.../set:tmp:<取反数据>` 存入临时键；再 `dict://.../bitop:not:<目标缓存键>:tmp` 还原。
5. `dict://.../get:<目标缓存键>` 确认值以 `think_serialize:` 开头且内容完整。
6. 访问会读取该缓存键的业务点，触发反序列化与文件写入；随后访问生成的 Webshell。
7. 若改用 gopher：把 RESP 报文整体二次 URL 编码（`%250d%250a`），需要 `\x00` 时用 `%2500`，或直接构造 `*3 $3 set $3 key $4 aa\x00a` 的 RESP 数组形式。

## PoC

dict 通道的取反走私（Python 示意）：

```python
payload = b"think_serialize:" + serialized_gadget   # 含 \x00、冒号、问号
neg = bytes(b ^ 0xFF for b in payload)              # 按位取反，避开 dict 受限字符
# dict://127.0.0.1:6379/set:tmp:<urlencode(neg)>
# dict://127.0.0.1:6379/bitop:not:<cache_key>:tmp   # 还原为原始 payload
```

gopher 传 `\x00` 的 RESP 数组形式（外层还需再编码一次）：

```text
gopher://127.0.0.1:6379/_*3%250d%250a$3%250d%250aset%250d%250a$3%250d%250akey%250d%250a$4%250d%250aaa%2500a%250d%250aquit
```

## 变体与关联

- 关联：[[web-php-deserialization-thinkphp50-file-set-short-open-tag-iconv-ebcdic-webshell]]（同 TP5.0.24 `File::set` 写链与过滤器选择；本卡补充的是「Redis 缓存注入 + think_serialize 触发 + dict 字符走私」入口）。
- 关联：[[web-php-rce-put-contents-exit-prefix-filter-matrix-alternatives]]（死亡前缀过滤器矩阵，含 `convert.iconv.UCS-2LE.UCS-2BE` 两字节反转与 UCS-4 长度要求；原文最终用 UCS-2 成功）。
- 关联：[[pentest-initial-access-redis-dict-single-command-writefile-chain]]（dict 单命令打 Redis 写文件链的 `\xHH` 转义方案，与本卡 bitop 取反互补）。
- 关联：[[pentest-initial-access-redis-resp-bulk-payload-gopher-encoding]]（gopher RESP 报文构造与二次编码规则）。
- 变体：Redis `bitfield` 可按位设置字符（如 `bitfield key set i8 #5 25 set i8 #10 97 ...`），可代替 bitop 逐字节拼出任意数据。
- 变体：gopher 通道本身可传 `\x00`（`%2500` 双层编码），原文该目标因 gopher 无回显才选 dict。
- 边界：缓存键名/前缀未知时无法命中业务读取点；`think_serialize:` 前缀与 `substr(...,16)` 需与驱动实现一致；Redis 有密码或不可达时链不成立。

## 检测与防御

- 防御：Redis 设置强密码并绑定 127.0.0.1/内网 ACL；SSRF 入口限制协议（禁用 `file://`、`gopher://`、`dict://`）与目标地址白名单。
- 防御：升级 ThinkPHP 修复版本；缓存数据加签名/校验，禁止把外部可写缓存直接当作可信序列化数据反序列化。
- 检测：Web 进程发起含 `dict://`/`gopher://`/`file://` 的请求；Redis 中出现 `think_serialize:` 开头的键、`bitop`/`bitfield`/异常 `set` 命令；ThinkPHP 报 `variable type error: boolean` 等异常。
- 检测：访问日志中同一参数反复出现 URL 编码的 `%253a`、`%2500`、`%250d%250a` 等 gopher/RESP 特征。
