---
id: web-php-metinfo-config-safe-php-ts-source-leak
title: MetInfo config_safe.php 在 PHP-TS 构建下直接访问返回源码：从 <?php/*net_webkeys*/?> 明文读出 authcode 加密密钥
type: scenario
domain: web
path: web/php
technique: metinfo-config-safe-php-ts-source-leak
tags:
- php
- metinfo
- cms
- source-disclosure
- info-leak
- misconfiguration
- php-ts
- net-webkeys
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1344
  verified_at: '2026-12-17T03:49:23+08:00'
  notes: 已对照原文全文与截图核对：/config/config_safe.php 单行注释内容、phpstudy 下 PHP-TS 返回源码（view-source 可见 net_webkeys）与 PHP-NTS 仅 Warning 的现象、authcode 密钥用途均与原文一致；原文只在标题/首行对 SQL 注入标注 metinfo<=6.1.3，该泄露为 PHP-TS 构建环境行为且未声明受影响 MetInfo 版本，affected_versions 已清除；未复跑复现。
url: /docs/web/php/web-php-metinfo-config-safe-php-ts-source-leak/
draft: false
kb_aliases:
- config_safe.php 源码泄露
- MetInfo net_webkeys 泄露
- view-source config_safe.php
- PHP-TS 源码直出
- MetInfo 加密 key 泄露
---

## 一句话结论

MetInfo 的 `/config/config_safe.php` 只有一行 `<?php/*<net_webkeys>*/?>`，敏感 key 藏在 PHP 注释里；作者实测在 phpstudy 的 PHP-TS（线程安全）构建下直接请求或 `view-source:` 该文件，服务器返回未执行的原始文本，`net_webkeys` 随之明文泄露（同环境 PHP-NTS 构建只输出 Warning、不泄露）。拿到该 key 即可用 MetInfo 的 authcode 算法自行加密任意明文参数（如会员接口的 `p`），是伪装/绕过过滤器类加密参数注入的前置钥匙。

## 原理

- **文件内容**：`config_safe.php` 为 `<?php/*<net_webkeys>*/?>`，正常情况下应被 PHP 解析执行、无任何输出；`net_webkeys` 是 `auth` 类（`$this->auth_key = $_M['config']['net_webkeys']`）做 authcode 加解密所使用的密钥，决定所有 `$auth->decode()` 加密参数能否伪造。
- **PHP-TS 下的异常行为**：作者在 phpstudy 的 `php-5.x.x + Apache`（线程安全版）下直接 `view-source:http://<host>/config/config_safe.php`，看到的是原文 `<?php/*<net_webkeys>*/?>`（即文件被当作静态文本返回，PHP 未执行）；切到对应版本的 PHP-NTS 构建，同一请求只出现一条 Warning（未泄露 key 内容）。原文把差异归因为 PHP 版本（TS vs NTS）问题，未再深究底层机制，因此该泄露是否出现取决于目标部署环境。
- **为什么可利用**：`net_webkeys` 一旦泄露，攻击者可在本地按 MetInfo 的 authcode 实现（Discuz 风格 XOR+base64+过期时间+md5 签名，密钥先 md5）生成任意合法密文，从而绕过“加密参数在业务层解密后才使用、全局过滤看不见明文”的防线（典型利用见 MetInfo 会员邮箱绑定前台 SQL 注入）。
- **与普通源码泄露的区别**：不需要读写文件、不需要关闭 PHP 解析配置（如 `.htaccess engine 0`），只要该环境对 `config_safe.php` 直接返回源码即可。

## 触发条件

- 目标为 MetInfo（原文标注 <= 6.1.3），`/config/config_safe.php` 可从 Web 直接访问（未做访问控制）。
- 运行环境为 PHP-TS 构建（phpstudy 中带 `+ Apache` 的线程安全版本；原文以 php-5.4.45 + Apache 复现）；PHP-NTS 下不泄露。
- 文件中存在 `<?php/*...*/?>` 形式的 `net_webkeys`。

## 利用步骤

1. 请求 `http://<target>/config/config_safe.php`（或浏览器 `view-source:` 查看源码）。
2. 若响应体为 `<?php/*<net_webkeys>*/?>`，取 `/*` 与 `*/` 之间的字符串即 `net_webkeys`。
3. 若响应为空或只有 Warning（如 NTS 构建），此泄露不成立，需改走源码/备份/`.svn` 等其他 key 来源。
4. 用取得的 key 在本地实例化 MetInfo 的 auth 类（`auth_key` 设为该值），`encode` 任意 payload 生成加密参数，用于后续加密参数类注入。

## PoC

```http
GET /config/config_safe.php HTTP/1.1
Host: <target>
```

```text
# PHP-TS 构建下的响应（原文示意）
<?php/*<net_webkeys>*/?>
# PHP-NTS 构建下的响应：Warning 信息，不含 key
```

## 变体与关联

- 变体：`net_webkeys` 也可经源码打包下载、备份文件、`.svn` 目录等泄露获得（见 [[web-generic-sqli-metinfo-authcode-encrypted-param-unanchored-email]]）。
- 关联：[[web-generic-sqli-metinfo-member-emailadd-authcode-p-time-blind]]（本 key 泄露后的直接利用：会员邮箱绑定接口 `p` 参数 SQL 注入）。
- 同类 PHP 源码直出/配置错误：[[web-php-htaccess-engine-off-source-disclosure]]（`.htaccess` 关闭 PHP 解析）、[[web-php-builtin-server-malformed-request-php-source-disclosure]]（内置服务器畸形请求读源码）。
- 边界：PHP-NTS 或修复了 Web 访问控制时不成立；不同部署（Nginx/FastCGI）需自行验证是否同样直出。

## 检测与防御

- 防御：把 `config_safe.php` 移出 Web 根或禁止直接访问（Web 服务器 deny `/config/`）；确认目标环境的 PHP 处理器配置正常，`.php` 文件确实被执行；定期轮换 `net_webkeys`（已泄露的 key 应视为失效）。
- 检测：访问日志中出现对 `/config/config_safe.php` 的 GET 且返回 200、响应体含 `<?php/*`；对配置目录的批量扫描行为。
