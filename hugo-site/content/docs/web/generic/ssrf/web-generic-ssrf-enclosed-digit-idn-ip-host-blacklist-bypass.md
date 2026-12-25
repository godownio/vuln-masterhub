---
id: web-generic-ssrf-enclosed-digit-idn-ip-host-blacklist-bypass
title: SSRF 黑名单绕过：用带圈数字（⑫→12、⑦→7、①→1）拼出“非规范 IP”主机，检查看到的只是 Unicode 字符，cURL 经 IDNA/UTS46 映射后才变成 12.0.0.1 / 127.0.0.1
type: scenario
domain: web
path: web/generic/ssrf
technique: ssrf-enclosed-digit-idna-host-ip-blacklist-bypass
tags:
- ssrf
- idna
- punycode
- uts46
- enclosed-alphanumerics
- circled-numbers
- blacklist
- filter-bypass
- curl
- php
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1430
  verified_at: '2026-12-20T15:25:59+08:00'
  notes: '已对照原文核对：带圈数字 ⑫(U+246B)→12 经 IDNA/UTS46 归一化、curl http://⑫.0.0.1:12121 与 nc 收到 Host: ⑫.0.0.1:12121、check.php 第50行改写 URL 后仍发请求，均与原文及图08-10一致；⑫⑦.0.0.①→127.0.0.1 标注为推导变体；与既有带圈字母卡为同机制不同IP/域名场景；未实测。'
url: /docs/web/generic/ssrf/web-generic-ssrf-enclosed-digit-idn-ip-host-blacklist-bypass/
draft: false
kb_aliases:
- 带圈数字 SSRF 绕过
- ⑫.0.0.1
- IDNA 数字映射 IP
- Punycode 编码绕过 SSRF
- 圈号数字主机名
- circled digit SSRF bypass
- UTS46 numeral mapping
---

## 一句话结论

当 SSRF 检查按 URL 原文字符串判断主机（拦截内网 IP / 黑名单 IP / 只认“合法 IP 格式”），而真正发请求的客户端（如带 libidn 的 cURL）会对主机名做 IDNA/UTS46 归一化时，可以把 IP 里的数字换成带圈数字：`⑫`（U+246B）归一化为 `12`，`http://⑫.0.0.1:12121` 在检查方看来只是 Unicode 字符串，cURL 却按 `12.0.0.1` 去连；同理 `⑫⑦.0.0.①` 可归一化成 `127.0.0.1`。原文用 SSRF 检查脚本 check.php + 本地 nc 验证了 cURL 会接受并发出 `http://⑫.0.0.1:12121` 的请求（Host 头保持 Unicode 原样）。

## 原理

- **Enclosed Alphanumerics 的兼容映射**：Unicode 带圈数字 ⓪（U+24EA）、①–⑳（U+2460–U+2473，映射 1–20）、㉑–㉟ 等在 NFKC/UTS46 兼容映射表中展开为 ASCII 数字串：①→1、⑦→7、⑫→12、⑮→15……带圈字母与兼容方块符号同理（ⓔ→e、㎉→kcal、㎝→cm）。
- **IDNA 归一化发生在解析主机时**：支持 IDN 的 cURL（原文 curl 7.54.0）按 IDNA 把主机名转成 ASCII 用于连接/DNS，但发出的 HTTP `Host` 头仍是原始 Unicode 形式（原文 nc 侧看到 `Host: ⑫.0.0.1:12121`）。PHP 的 parse_url / filter_var / 正则若不先做 IDNA 映射，看到的只是 `⑫.0.0.1` 这个既不是 `\d+\.\d+\.\d+\.\d+`、也不等于任何黑名单项的字符串。
- **为什么能绕过**：检查与执行的对象表示不一致——检查方看到字符串 `⑫.0.0.1`；执行方归一化后连 `12.0.0.1`（或按同样映射构造的 `127.0.0.1`）。逐位替换可把 IP 完全写成圈号；多位数映射（⑫→12）还会改变字符数，绕过按长度/字符集做的判断。
- **原文验证**：`curl ⑫.0.0.1:12121` 打到本地 nc，nc 收到 `GET / HTTP/1.1` 与 `Host: ⑫.0.0.1:12121`；把 SSRF 检查脚本 check.php（截图中的 safe_request：curl_init / CURLOPT_URL / CURLOPT_RETURNTRANSFER，按 redirect_url 递归）第 50 行改为 `$url='http://⑫.0.0.1:12121';` 后 `php -f check.php` 仍发出请求（原文称成功 bypass SSRF 限制）。
- **同源的句号变体**：IDNA 还把表意句号 `。`（U+3002）、半角 `｡`（U+FF61）、`﹒`（U+FE52）、全角 `．`（U+FF0E）映射成 `.`；原文 gif 演示 `window.open("https://google。com")` 被浏览器当作 `google.com` 打开——只认 ASCII `.` 的 URL 过滤器/黑名单同样会出现“检查串 ≠ 实际域名”。
- **环境依赖**：是否映射取决于客户端实现（libidn/libidn2 的 curl、浏览器等；严格 IDNA2008 的库如 Python idna 会拒绝这类码点；未启用 IDN 的 libcurl 不映射）。原文环境为支持 IDN 的 curl。

## 触发条件

- SSRF/URL 校验发生在 IDNA 归一化之前：正则判 IP、黑名单比对（`127.0.0.1`、内网段）、域名后缀匹配等。
- 实际发起请求的组件会做 IDNA/UTS46 兼容映射（带 IDN 的 libcurl、浏览器等，按实现验证）。
- 归一化后的主机是合法 IP/域名（带圈数字可拼任意 IPv4）。

## 利用步骤

1. 确认检查是字符串层：`http://127.0.0.1/` 被拦、报错信息/回显能看出校验发生在解析前。
2. 用带圈数字替换 IP 数字：0→⓪、1→①…9→⑨、10→⑩、11→⑪、12→⑫ …（例：`12.0.0.1` → `⑫.0.0.1`；`127.0.0.1` → `⑫⑦.0.0.①`；`192.168.0.1` → `①⑨②.①⑥⑧.⓪.①`）。
3. 提交 `http://⑫.0.0.1:12121/` 一类 URL，确认请求已发出/目标收到（回连或响应差异）；Host 头为 Unicode 原样，后端虚拟主机若按 Host 匹配需自行适配。
4. 若客户端不做映射，换其它兼容字符族（带圈字母、兼容方块 ㎉/㎝、句号变体）或回退其他 SSRF 绕过手法。

## PoC

```text
# 原文演示：带圈数字 ⑫ (U+246B) 经 IDNA 映射为 "12"
curl http://⑫.0.0.1:12121
# nc -lvv 12121 收到：
GET / HTTP/1.1
Host: ⑫.0.0.1:12121
User-Agent: curl/7.54.0
Accept: */*
```

```php
// 原文 check.php 第 50 行改为带圈数字形式后仍发出请求
$url = 'http://⑫.0.0.1:12121';
safe_request_url($url);
```

```text
# 构造变体（按同一映射推导，原文未验证）：⑫→12、⑦→7、①→1
http://⑫⑦.0.0.①/   →  IDNA 归一化后为 127.0.0.1
```

## 变体与关联

- 关联：[[web-generic-ssrf-enclosed-alphanumeric-idna-host-blacklist-bypass]]（同机制：带圈*字母*把域名写成 `ⓔⓧⓐⓜⓟⓛⓔ.ⓒⓞⓜ`；本卡是带圈*数字*→ IP，且 ⑫→12 这类多位数映射可改变字符数）。
- 关联：[[web-generic-ssrf-golang-idna-ascii-punycode-blacklist-bypass]]（Go idna 的 xn-- 纯 ASCII 标签归一化绕过）；[[pentest-initial-access-homograph-idn-domain-phishing]]（IDN 同形字符钓鱼，同一机制的人眼侧）。
- 变体：兼容方块符号（㎉→kcal、㎝→cm）、带圈字母 ↔ 域名的组合；句号变体 `。`/`｡`/`﹒`/`．`→`.`（原文 gif：`window.open("https://google。com")` 最终打开 google.com）。
- 关联现象（原文演示）：同一域名在 JS 中两种写法字符串不相等——`document.domain` 为 `www.15.ee` 时 `'www.⑮.ee' == document.domain` 为 false，`document.domain='⑮.ee'` 设置成功（归一化为 `15.ee`），`'⑮.eee'` 报 DOMException（`'15.eee' is not a suffix of '15.ee'`）；前端用 Unicode 串做同域比较时要注意。
- 边界：客户端不做 IDNA 映射（严格 IDNA2008 库/无 IDN 的 libcurl）则失败；Host 头的 Unicode 字面可能被后端虚拟主机拒绝。

## 检测与防御

- 校验必须在归一化之后：先用 UTS46/IDNA 把主机转成 ASCII（如 idn_to_ascii），再判 IP/私网/黑名单；或直接拒绝含非 ASCII 字符的 host。
- 不要只用正则/字符串匹配判断 host 是否 IP：归一化后再用 inet_pton 等 IP 解析库校验；DNS 解析结果与连接 IP 再复查私网段。
- 检测日志：host 中出现带圈数字、兼容方块字符、非 ASCII 句号等 IDN 混淆特征即告警。
